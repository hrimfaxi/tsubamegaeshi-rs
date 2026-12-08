use std::borrow::Cow;
use std::collections::HashSet;

/// 规范化域名：去除首尾点号，转小写
pub fn canonical_domain(domain: &str) -> String {
    canonical_domain_cow(domain).into_owned()
}

/// 与 `canonical_domain` 相同，但输入已规范化时借用原串，不分配。
///
/// 调用方传入的域名通常已经是规范形式（查询路径上的 `clean_domain`、
/// 启动时经 `DomainList::new` 处理的名单），此时返回 `Cow::Borrowed`。
pub fn canonical_domain_cow(domain: &str) -> Cow<'_, str> {
    let trimmed = domain.trim_matches('.');
    if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

/// 依次产出 `domain` 自身及各级父域名，跳过最后一级标签（顶级域）。
///
/// 产出的是原串的切片，不分配——需要逐层查表的场景用它，不要自己
/// `split('.').collect()` 再 `join(".")`。
///
/// `domain` 必须已规范化（小写、无首尾点号），否则大小写和点号都会影响结果。
///
/// ```
/// // example.com -> ["example.com"]（不产出 "com"）
/// // a.b.example.com -> ["a.b.example.com", "b.example.com", "example.com"]
/// ```
pub fn parent_label_suffixes(domain: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(domain);
    std::iter::from_fn(move || {
        let current = rest?;
        // 不带点号就是最后一级标签，不参与匹配
        let (_, tail) = current.split_once('.')?;
        rest = tail.contains('.').then_some(tail);
        Some(current)
    })
}

/// 规范化后的域名后缀列表。
///
/// 构建时一次性规范化、去空、去重；匹配时逐层父域名查表，是 O(标签数) 次哈希，
/// 而不是对着名单逐条做后缀比较——名单上千条时两者差一个数量级以上。
///
/// 匹配语义与 `domain_matches_suffix_canonical` 一致：条目命中自身及其所有子域名，
/// 顶级标签条目（`com`）同样生效。
#[derive(Debug)]
pub struct DomainList {
    set: HashSet<String>,
}

impl DomainList {
    /// 从配置里的原始条目构建：规范化、去空、去重。规范化后为空则返回 None，
    /// 等同于未配置。
    pub fn new(items: impl IntoIterator<Item = String>) -> Option<Self> {
        let set: HashSet<String> = items
            .into_iter()
            .map(|item| canonical_domain(&item))
            .filter(|item| !item.is_empty())
            .collect();

        (!set.is_empty()).then_some(Self { set })
    }

    /// `domain` 必须已规范化（小写、无首尾点号）。
    pub fn contains(&self, domain: &str) -> bool {
        parent_label_suffixes(domain).any(|suffix| self.set.contains(suffix))
            // 顶级标签不参与逐层遍历，单独补一次，让 `com` 这类条目照样命中
            || self
                .set
                .contains(domain.rsplit('.').next().unwrap_or(domain))
    }
}

/// 域名后缀匹配。
///
/// 匹配：
/// - `example.com` == `example.com`
/// - `www.example.com` ends with `.example.com`
///
/// 不匹配：
/// - `badexample.com` 不应匹配 `example.com`
///
/// 注意：会为两个输入各分配一个 String 做规范化。
/// 如果输入已规范化，请使用 `domain_matches_suffix_canonical`。
#[cfg(test)]
fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let d_norm = canonical_domain(domain);
    let s_norm = canonical_domain(suffix);
    domain_matches_suffix_canonical(&d_norm, &s_norm)
}

/// 后缀匹配的内部实现，假设两个输入都已规范化（小写、无尾部点号）。
///
/// 生产路径已全部走 `DomainList`；这个逐条比较的版本留作测试里的对照实现。
#[cfg(test)]
pub(crate) fn domain_matches_suffix_canonical(domain: &str, suffix: &str) -> bool {
    let d_len = domain.len();
    let s_len = suffix.len();

    // 长度边界短路
    if d_len < s_len {
        return false;
    }

    // 规范化后完全相等 (例如 domain: "google.com", suffix: "google.com")
    if d_len == s_len {
        return domain == suffix;
    }

    // 处理子域名后缀匹配 (例如 domain: "www.google.com", suffix: "google.com")
    if domain.ends_with(suffix) {
        let prev_char_idx = d_len - s_len - 1;
        if let Some(c) = domain.as_bytes().get(prev_char_idx) {
            return *c == b'.';
        }
    }

    false
}

/// 检查域名是否匹配强制列表中的任一条目。
///
/// 注意：会为每个 pattern 分配一个 String 做规范化。
/// 如果 domain 已规范化，请使用 `is_forced_canonical`。
#[cfg(test)]
fn is_forced(domain: &str, list: &Option<Vec<String>>) -> bool {
    let Some(items) = list else {
        return false;
    };

    items
        .iter()
        .any(|pattern| domain_matches_suffix(domain, pattern))
}

/// 检查域名是否匹配强制列表中的任一条目。
/// 与 `is_forced` 相同，但假设 domain 已规范化，跳过 `canonical_domain` 分配。
///
/// 生产路径已全部走 `DomainList`；这个逐条比较的版本留作测试里的对照实现。
#[cfg(test)]
pub fn is_forced_canonical(domain: &str, list: &Option<Vec<String>>) -> bool {
    let Some(items) = list else {
        return false;
    };

    items
        .iter()
        .any(|pattern| domain_matches_suffix_canonical(domain, pattern))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_matches_suffix() {
        // 1. 完全相等的情况
        assert!(domain_matches_suffix("google.com", "google.com"));
        assert!(
            domain_matches_suffix("Google.Com", "google.com"),
            "应该忽略大小写"
        );

        // 2. 标准子域名匹配
        assert!(domain_matches_suffix("www.google.com", "google.com"));
        assert!(domain_matches_suffix("mail.www.google.com", "google.com"));
        assert!(domain_matches_suffix("a.b.c.d.google.com", "google.com"));

        // 3. 相似但【不应该】匹配的情况（经典边界漏洞）
        assert!(
            !domain_matches_suffix("notgoogle.com", "google.com"),
            "防止字符串部分包含的伪匹配"
        );
        assert!(!domain_matches_suffix("fakegoogle.com", "google.com"));
        assert!(
            !domain_matches_suffix("google.com.cn", "google.com"),
            "后缀不同不应匹配"
        );
        assert!(
            !domain_matches_suffix("com", "google.com"),
            "长度不够不应匹配"
        );

        // 4. 各种恶心的 FQDN 尾部点（Trailing Dot）情况
        // 因为入口进来了 canonical_domain，所以这些行为必须表现一致且安全
        assert!(domain_matches_suffix("google.com.", "google.com"));
        assert!(domain_matches_suffix("google.com", "google.com."));
        assert!(domain_matches_suffix("google.com.", "google.com."));
        assert!(domain_matches_suffix("www.google.com.", "google.com"));
        assert!(domain_matches_suffix("www.google.com", "google.com."));
        assert!(domain_matches_suffix("www.google.com.", "google.com."));

        // 5. 空字符或非法边界防御
        assert!(!domain_matches_suffix("", "google.com"));
        assert!(!domain_matches_suffix("google.com", ""));
        assert!(domain_matches_suffix("", ""));
    }

    // ========== canonical_domain ==========

    #[test]
    fn test_canonical_domain_lowercase() {
        assert_eq!(canonical_domain("Example.COM"), "example.com");
    }

    #[test]
    fn test_canonical_domain_leading_dot() {
        assert_eq!(canonical_domain(".example.com"), "example.com");
    }

    #[test]
    fn test_canonical_domain_trailing_dot() {
        assert_eq!(canonical_domain("example.com."), "example.com");
    }

    #[test]
    fn test_canonical_domain_both_dots_and_case() {
        assert_eq!(canonical_domain(".Example.COM."), "example.com");
    }

    #[test]
    fn test_canonical_domain_empty() {
        assert_eq!(canonical_domain(""), "");
    }

    #[test]
    fn test_canonical_domain_only_dot() {
        assert_eq!(canonical_domain("."), "");
    }

    // ========== canonical_domain_cow ==========

    #[test]
    fn test_canonical_domain_cow_borrows_when_canonical() {
        let domain = "example.com";
        assert!(matches!(
            canonical_domain_cow(domain),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[test]
    fn test_canonical_domain_cow_owns_when_uppercase() {
        assert_eq!(canonical_domain_cow("Example.COM"), "example.com");
        assert!(matches!(
            canonical_domain_cow("Example.COM"),
            std::borrow::Cow::Owned(_)
        ));
    }

    #[test]
    fn test_canonical_domain_cow_trims_dots_without_allocating() {
        // 去点号不需要重新分配：借用的是原串的子切片
        let domain = ".example.com.";
        let got = canonical_domain_cow(domain);
        assert_eq!(got, "example.com");
        assert!(matches!(got, std::borrow::Cow::Borrowed(_)));
    }

    // ========== parent_label_suffixes ==========

    fn suffixes(domain: &str) -> Vec<&str> {
        parent_label_suffixes(domain).collect()
    }

    #[test]
    fn test_parent_label_suffixes_skips_tld() {
        assert_eq!(suffixes("example.com"), vec!["example.com"]);
    }

    #[test]
    fn test_parent_label_suffixes_walks_all_levels() {
        assert_eq!(
            suffixes("a.b.example.com"),
            vec!["a.b.example.com", "b.example.com", "example.com"]
        );
    }

    #[test]
    fn test_parent_label_suffixes_single_label() {
        assert!(suffixes("localhost").is_empty());
        assert!(suffixes("").is_empty());
    }

    #[test]
    fn test_parent_label_suffixes_empty_labels() {
        // canonical_domain 不折叠连续点号，产出仍与逐级 split/join 一致
        assert_eq!(suffixes("a..b.com"), vec!["a..b.com", ".b.com", "b.com"]);
    }

    #[test]
    fn test_parent_label_suffixes_borrows_slices() {
        // 产出的每一段都必须是原串的切片，不能是拼出来的新 String
        let domain = "a.b.example.com";
        let base = domain.as_ptr() as usize;
        for s in parent_label_suffixes(domain) {
            let offset = s.as_ptr() as usize - base;
            assert_eq!(&domain[offset..offset + s.len()], s);
        }
    }

    // ========== DomainList ==========

    fn list(items: &[&str]) -> Option<DomainList> {
        DomainList::new(items.iter().map(|s| s.to_string()))
    }

    #[test]
    fn test_domain_list_empty_is_none() {
        assert!(DomainList::new([]).is_none());
        assert!(DomainList::new(["".to_string()]).is_none());
        assert!(DomainList::new(["".to_string(), ".".to_string(), "..".to_string()]).is_none());
    }

    #[test]
    fn test_domain_list_normalizes_on_build() {
        let list = list(&["Example.COM", ".test.org.", ""]).unwrap();
        assert!(list.contains("example.com"));
        assert!(list.contains("test.org"));
        assert!(!list.contains("com"), "空条目必须被丢掉");
    }

    #[test]
    fn test_domain_list_dedups() {
        // 三个大小写变体规范化后是同一个条目，必须只留一份。
        // 断言条数而不是 contains：contains 对「没去重」也成立，而条数还能
        // 连带发现规范化失效（三个变体会各留一份）。
        let list = list(&["example.com", "Example.COM", "EXAMPLE.com"]).unwrap();
        assert_eq!(list.set.len(), 1, "规范化后的重复条目必须合并");
        assert!(list.contains("example.com"));
    }

    #[test]
    fn test_domain_list_matches_self_and_subdomains() {
        let list = list(&["example.com"]).unwrap();
        assert!(list.contains("example.com"));
        assert!(list.contains("www.example.com"));
        assert!(list.contains("a.b.example.com"));
    }

    #[test]
    fn test_domain_list_no_false_suffix_match() {
        let list = list(&["example.com"]).unwrap();
        assert!(!list.contains("notexample.com"));
        assert!(!list.contains("example.com.cn"));
        assert!(!list.contains("example.org"));
        assert!(!list.contains("com"));
    }

    #[test]
    fn test_domain_list_matches_top_level_entry() {
        // 顶级标签条目照样生效，与 domain_matches_suffix_canonical 一致
        let list = list(&["com"]).unwrap();
        assert!(list.contains("example.com"));
        assert!(list.contains("a.b.example.com"));
        assert!(list.contains("com"));
        assert!(!list.contains("example.org"));
    }

    #[test]
    fn test_domain_list_single_label_query() {
        let list = list(&["localhost", "example.com"]).unwrap();
        assert!(list.contains("localhost"));
        assert!(!list.contains("local"));
    }

    #[test]
    fn test_domain_list_empty_query() {
        let list = list(&["example.com"]).unwrap();
        assert!(!list.contains(""));
    }

    /// 集合实现与逐条比较的参照实现必须同结论——包括顶级标签条目、
    /// 单标签域名、畸形点号这些边界。
    ///
    /// 顶级标签条目用 `net` 而不是 `com`：一旦写成 `com`，`a..b.com`、`b.com`、
    /// `notexample.com` 都会因为 `com` 命中，`a..b.com` 那个条目自身有没有生效
    /// 就再也测不出来（把 `new` 改成丢弃含 `..` 的条目，测试照样通过）。
    #[test]
    fn test_domain_list_matches_linear_reference() {
        let entries = ["example.com", "net", "localhost", "a..b.com", "test.org"];
        let set = list(&entries);
        let linear = Some(entries.iter().map(|s| s.to_string()).collect::<Vec<_>>());

        let cases = [
            ("example.com", true),
            ("www.example.com", true),
            ("a.b.example.com", true),
            ("notexample.com", false),
            ("example.com.cn", false),
            ("example.org", false),
            ("com", false),
            ("net", true),
            ("x.net", true),
            ("sub.x.net", true),
            ("localhost", true),
            ("local", false),
            ("a..b.com", true),
            ("b.com", false),
            ("", false),
            ("test.org", true),
            ("sub.test.org", true),
        ];

        for (probe, expected) in cases {
            let got = set.as_ref().is_some_and(|l| l.contains(probe));
            assert_eq!(got, expected, "集合实现结论不符: {probe:?}");
            assert_eq!(
                got,
                is_forced_canonical(probe, &linear),
                "集合实现与参照实现结论不一致: {probe:?}"
            );
        }
    }

    // ========== domain_matches_suffix ==========

    #[test]
    fn test_domain_matches_suffix_exact() {
        assert!(domain_matches_suffix("google.com", "google.com"));
    }

    #[test]
    fn test_domain_matches_suffix_case_insensitive() {
        assert!(domain_matches_suffix("Google.Com", "google.com"));
    }

    #[test]
    fn test_domain_matches_suffix_single_subdomain() {
        assert!(domain_matches_suffix("www.google.com", "google.com"));
    }

    #[test]
    fn test_domain_matches_suffix_deep_subdomain() {
        assert!(domain_matches_suffix("a.b.c.google.com", "google.com"));
    }

    #[test]
    fn test_domain_matches_suffix_not_a_subdomain_1() {
        assert!(!domain_matches_suffix("notgoogle.com", "google.com"));
    }

    #[test]
    fn test_domain_matches_suffix_not_a_subdomain_2() {
        assert!(!domain_matches_suffix("fakegoogle.com", "google.com"));
    }

    #[test]
    fn test_domain_matches_suffix_longer_tld() {
        assert!(!domain_matches_suffix("google.com.cn", "google.com"));
    }

    #[test]
    fn test_domain_matches_suffix_shorter_domain() {
        assert!(!domain_matches_suffix("com", "google.com"));
    }

    #[test]
    fn test_domain_matches_suffix_trailing_dot_domain() {
        assert!(domain_matches_suffix("google.com.", "google.com"));
    }

    #[test]
    fn test_domain_matches_suffix_trailing_dot_suffix() {
        assert!(domain_matches_suffix("google.com", "google.com."));
    }

    #[test]
    fn test_domain_matches_suffix_both_trailing_dots() {
        assert!(domain_matches_suffix("www.google.com.", "google.com."));
    }

    #[test]
    fn test_domain_matches_suffix_empty_domain() {
        assert!(!domain_matches_suffix("", "google.com"));
    }

    #[test]
    fn test_domain_matches_suffix_empty_suffix() {
        assert!(!domain_matches_suffix("google.com", ""));
    }

    #[test]
    fn test_domain_matches_suffix_both_empty() {
        // 与当前实现保持一致：空字符串视为相等
        assert!(domain_matches_suffix("", ""));
    }

    // ========== is_forced ==========

    #[test]
    fn test_is_forced_none_list() {
        assert!(!is_forced("google.com", &None));
    }

    #[test]
    fn test_is_forced_exact_match() {
        let list = Some(vec!["google.com".to_string()]);
        assert!(is_forced("google.com", &list));
    }

    #[test]
    fn test_is_forced_subdomain_match() {
        let list = Some(vec!["google.com".to_string()]);
        assert!(is_forced("www.google.com", &list));
    }

    #[test]
    fn test_is_forced_multi_rule_hit_one() {
        let list = Some(vec!["google.com".to_string(), "github.com".to_string()]);
        assert!(is_forced("api.github.com", &list));
    }

    #[test]
    fn test_is_forced_no_match() {
        let list = Some(vec!["google.com".to_string(), "github.com".to_string()]);
        assert!(!is_forced("example.org", &list));
    }

    #[test]
    fn test_is_forced_case_insensitive() {
        let list = Some(vec!["Google.COM".to_string()]);
        assert!(is_forced("www.google.com", &list));
    }

    // ========== domain_matches_suffix_canonical ==========

    #[test]
    fn test_canonical_exact() {
        assert!(domain_matches_suffix_canonical("google.com", "google.com"));
    }

    #[test]
    fn test_canonical_subdomain() {
        assert!(domain_matches_suffix_canonical(
            "www.google.com",
            "google.com"
        ));
    }

    #[test]
    fn test_canonical_not_subdomain() {
        assert!(!domain_matches_suffix_canonical(
            "notgoogle.com",
            "google.com"
        ));
    }

    #[test]
    fn test_canonical_shorter() {
        assert!(!domain_matches_suffix_canonical("com", "google.com"));
    }

    // ========== is_forced_canonical ==========

    #[test]
    fn test_is_forced_canonical_none() {
        assert!(!is_forced_canonical("google.com", &None));
    }

    #[test]
    fn test_is_forced_canonical_hit() {
        let list = Some(vec!["google.com".to_string()]);
        assert!(is_forced_canonical("www.google.com", &list));
    }

    #[test]
    fn test_is_forced_canonical_miss() {
        let list = Some(vec!["google.com".to_string()]);
        assert!(!is_forced_canonical("example.org", &list));
    }
}
