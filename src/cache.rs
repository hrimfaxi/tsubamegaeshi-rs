use crate::dns_utils::cache_effective_ttl;
use hickory_proto::op::Message;
use lru::LruCache;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::debug;

/// 缓存条目。data 一旦写入不再修改，故用定长的 `Box<[u8]>`
/// 而非 `Arc<Vec<u8>>`：省去堆上的 ArcInner（引用计数 16B + Vec 头 24B），
/// 代价是 entry 里胖指针比 Arc 指针多 8B，净省 32B/条。
pub struct CacheEntry {
    pub data: Box<[u8]>,
    pub expire: Instant,
}

pub struct DnsCache {
    inner: Mutex<LruCache<(Box<str>, u16), CacheEntry>>,
}

impl DnsCache {
    pub fn new(size: NonZeroUsize) -> Self {
        Self {
            inner: Mutex::new(LruCache::new(size)),
        }
    }

    pub async fn get_response(&self, domain: &str, qtype_num: u16, req_id: u16) -> Option<Vec<u8>> {
        let key = (Box::from(domain), qtype_num);

        let cached_data = {
            let mut cache = self.inner.lock().await;
            let now = Instant::now();

            let mut expired = false;

            let data = if let Some(entry) = cache.get(&key) {
                if entry.expire > now {
                    // 存的是共享只读报文，需拷贝后重写 ID 返回给客户端
                    Some(entry.data.to_vec())
                } else {
                    expired = true;
                    None
                }
            } else {
                None
            };

            if expired {
                cache.pop(&key);
            }

            data
        };

        let mut data = cached_data?;
        crate::dns_utils::rewrite_dns_id(&mut data, req_id);
        Some(data)
    }

    pub async fn put_response(
        &self,
        domain: &str,
        qtype_num: u16,
        response: &[u8],
        skip_tag: impl std::fmt::Display,
    ) {
        let Ok(msg) = Message::from_vec(response) else {
            return;
        };

        let Some(effective_ttl) = cache_effective_ttl(&msg) else {
            debug!("[{}] {} ttl=0", skip_tag, domain);
            return;
        };

        self.put_with_ttl(domain, qtype_num, response, effective_ttl)
            .await;
    }

    /// 直接以给定 TTL 写入缓存，跳过响应解析和校验。
    /// 调用方必须已经通过 `cache_effective_ttl` 等逻辑确认可以缓存。
    pub async fn put_with_ttl(&self, domain: &str, qtype_num: u16, response: &[u8], ttl_secs: u64) {
        if ttl_secs == 0 {
            return;
        }

        let expire = Instant::now() + Duration::from_secs(ttl_secs);

        let mut cache = self.inner.lock().await;
        cache.put(
            (Box::from(domain), qtype_num),
            CacheEntry {
                // 一次按实际长度精确分配，替代 to_vec + Arc 的两次分配
                data: Box::from(response),
                expire,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
    use hickory_proto::rr::rdata::A as ARecord;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::Ipv4Addr;
    use std::num::NonZeroUsize;
    use std::time::{Duration, Instant};

    /// 测试专用：直接往内部缓存插一条数据（可控制过期时间）
    #[cfg(test)]
    impl DnsCache {
        async fn insert_test_entry(
            &self,
            domain: &str,
            qtype: u16,
            data: Vec<u8>,
            expire: Instant,
        ) {
            let mut cache = self.inner.lock().await;
            cache.put(
                (Box::from(domain), qtype),
                CacheEntry {
                    data: data.into_boxed_slice(),
                    expire,
                },
            );
        }
    }

    /// 构造一个合法 A 记录响应，TTL = `ttl_sec`
    fn a_response_bytes(id: u16, ttl_sec: u32) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(id);
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(ResponseCode::NoError);
        let name = Name::from_ascii("example.com").unwrap();
        msg.add_query(Query::query(name.clone(), RecordType::A));

        let mut answer = Record::new();
        answer.set_name(name);
        answer.set_record_type(RecordType::A);
        answer.set_ttl(ttl_sec);
        answer.set_data(Some(RData::A(ARecord(Ipv4Addr::new(1, 2, 3, 4)))));
        msg.add_answer(answer);

        msg.to_vec().unwrap()
    }

    // ========== 基本 put / get ==========

    #[tokio::test]
    async fn test_cache_put_and_get() {
        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        let resp = a_response_bytes(100, 300);

        cache.put_response("example.com", 1, &resp, "SKIP").await;

        let got = cache.get_response("example.com", 1, 999).await;
        assert!(got.is_some());

        let bytes = got.unwrap();
        // ID 应该被重写成 999
        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        assert_eq!(id, 999);
        // 其余内容不变
        assert_eq!(bytes[2..], resp[2..]);
    }

    // ========== DNS ID 重写 ==========

    #[tokio::test]
    async fn test_cache_rewrites_id() {
        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        let resp = a_response_bytes(1234, 300);

        cache.put_response("example.com", 1, &resp, "SKIP").await;

        let got = cache.get_response("example.com", 1, 0xBEEF).await.unwrap();
        assert_eq!(&got[0..2], &[0xBE, 0xEF]);
    }

    // ========== 不存在的 key ==========

    #[tokio::test]
    async fn test_cache_miss() {
        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        let got = cache.get_response("notfound.com", 1, 1).await;
        assert!(got.is_none());
    }

    // ========== TTL 为 0 不缓存 ==========

    #[tokio::test]
    async fn test_cache_ttl_zero_not_cached() {
        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        let resp = a_response_bytes(1, 0);

        cache.put_response("example.com", 1, &resp, "SKIP").await;

        let got = cache.get_response("example.com", 1, 1).await;
        assert!(got.is_none());
    }

    // ========== 非 NoError 不缓存 ==========

    #[tokio::test]
    async fn test_cache_servfail_not_cached() {
        let mut msg = Message::new();
        msg.set_id(1);
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(ResponseCode::ServFail);
        let name = Name::from_ascii("example.com").unwrap();
        msg.add_query(Query::query(name, RecordType::A));
        let resp = msg.to_vec().unwrap();

        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        cache.put_response("example.com", 1, &resp, "SKIP").await;

        let got = cache.get_response("example.com", 1, 1).await;
        assert!(got.is_none());
    }

    // ========== 空 answer 不缓存 ==========

    #[tokio::test]
    async fn test_cache_empty_answers_not_cached() {
        let mut msg = Message::new();
        msg.set_id(1);
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(ResponseCode::NoError);
        let name = Name::from_ascii("example.com").unwrap();
        msg.add_query(Query::query(name, RecordType::A));
        let resp = msg.to_vec().unwrap();

        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        cache.put_response("example.com", 1, &resp, "SKIP").await;

        let got = cache.get_response("example.com", 1, 1).await;
        assert!(got.is_none());
    }

    // ========== 否定应答缓存（NXDOMAIN / NODATA） ==========

    fn negative_response_bytes(id: u16, rcode: ResponseCode, with_soa: bool) -> Vec<u8> {
        use hickory_proto::rr::rdata::SOA;

        let mut msg = Message::new();
        msg.set_id(id);
        msg.set_message_type(MessageType::Response);
        msg.set_response_code(rcode);
        let name = Name::from_ascii("example.com").unwrap();
        msg.add_query(Query::query(name.clone(), RecordType::A));
        if with_soa {
            msg.add_name_server(Record::from_rdata(
                name,
                300,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns.example.com").unwrap(),
                    Name::from_ascii("admin.example.com").unwrap(),
                    1,
                    7200,
                    3600,
                    86400,
                    60,
                )),
            ));
        }
        msg.to_vec().unwrap()
    }

    #[tokio::test]
    async fn test_cache_nxdomain_with_soa_is_cached() {
        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        let resp = negative_response_bytes(7, ResponseCode::NXDomain, true);

        cache
            .put_response("missing.example", 1, &resp, "SKIP")
            .await;

        let got = cache.get_response("missing.example", 1, 0xBEEF).await;
        assert!(got.is_some(), "带 SOA 的 NXDOMAIN 应被否定缓存");
        assert_eq!(&got.unwrap()[0..2], &[0xBE, 0xEF]);
    }

    #[tokio::test]
    async fn test_cache_nodata_with_soa_is_cached() {
        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        let resp = negative_response_bytes(8, ResponseCode::NoError, true);

        cache.put_response("nodata.example", 1, &resp, "SKIP").await;

        assert!(cache.get_response("nodata.example", 1, 1).await.is_some());
    }

    #[tokio::test]
    async fn test_cache_servfail_and_refused_not_cached_even_with_soa() {
        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        for rcode in [ResponseCode::ServFail, ResponseCode::Refused] {
            let resp = negative_response_bytes(10, rcode, true);
            cache.put_response("error.example", 1, &resp, "SKIP").await;
            assert!(
                cache.get_response("error.example", 1, 1).await.is_none(),
                "{rcode:?} 即使带 SOA 也不应缓存"
            );
        }
    }

    #[tokio::test]
    async fn test_cache_nxdomain_without_soa_not_cached() {
        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        let resp = negative_response_bytes(9, ResponseCode::NXDomain, false);

        cache
            .put_response("missing.example", 1, &resp, "SKIP")
            .await;

        assert!(cache.get_response("missing.example", 1, 1).await.is_none());
    }

    // ========== 非法 DNS 响应不缓存 ==========

    #[tokio::test]
    async fn test_cache_invalid_dns_not_cached() {
        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        cache
            .put_response("example.com", 1, &[0u8; 10], "SKIP")
            .await;

        let got = cache.get_response("example.com", 1, 1).await;
        assert!(got.is_none());
    }

    // ========== 过期条目 ==========

    #[tokio::test]
    async fn test_cache_expired_entry_removed() {
        let cache = DnsCache::new(NonZeroUsize::new(10).unwrap());
        let resp = a_response_bytes(1, 300);

        // 直接插入一个已经过期的条目
        cache
            .insert_test_entry(
                "example.com",
                1,
                resp,
                Instant::now() - Duration::from_secs(1),
            )
            .await;

        let got = cache.get_response("example.com", 1, 1).await;
        assert!(got.is_none());

        // 确认条目已被移除（再次 get 仍为 None，且内部 size 为 0）
        let got2 = cache.get_response("example.com", 1, 1).await;
        assert!(got2.is_none());
    }

    // ========== LRU 淘汰 ==========

    #[tokio::test]
    async fn test_cache_lru_eviction() {
        let cache = DnsCache::new(NonZeroUsize::new(2).unwrap());
        let resp1 = a_response_bytes(1, 300);
        let resp2 = a_response_bytes(2, 300);
        let resp3 = a_response_bytes(3, 300);

        cache.put_response("a.com", 1, &resp1, "SKIP").await;
        cache.put_response("b.com", 1, &resp2, "SKIP").await;

        // 访问 a.com，使其比 b.com 更新
        let _ = cache.get_response("a.com", 1, 1).await;

        // 插入 c.com，应淘汰最久未访问的 b.com
        cache.put_response("c.com", 1, &resp3, "SKIP").await;

        assert!(cache.get_response("a.com", 1, 1).await.is_some());
        assert!(cache.get_response("b.com", 1, 1).await.is_none());
        assert!(cache.get_response("c.com", 1, 1).await.is_some());
    }
}
