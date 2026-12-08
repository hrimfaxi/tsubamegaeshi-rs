use std::borrow::Cow;

/// 规范化域名：去除首尾点号，转小写
pub fn canonical_domain(domain: &str) -> String {
    canonical_domain_cow(domain).into_owned()
}

/// 与 `canonical_domain` 相同，但输入已规范化时借用原串，不分配。
///
/// 调用方传入的域名通常已经是规范形式（查询路径上的 `clean_domain`、
/// 启动时经 `normalize_domain_list` 处理的名单），此时返回 `Cow::Borrowed`。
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
    let mut start = 0;
    let mut done = false;
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        let current = &domain[start..];
        // 不带点号就是最后一级标签，到此为止
        match current.find('.') {
            Some(pos) => {
                start += pos + 1;
                Some(current)
            }
            None => {
                done = true;
                None
            }
        }
    })
}

/// 规范化域名列表，空列表返回 None
pub fn normalize_domain_list(items: Option<Vec<String>>) -> Option<Vec<String>> {
    let items: Vec<String> = items
        .unwrap_or_default()
        .into_iter()
        .map(|s| canonical_domain(&s))
        .filter(|s| !s.is_empty())
        .collect();

    if items.is_empty() { None } else { Some(items) }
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

    // ========== normalize_domain_list ==========

    #[test]
    fn test_normalize_domain_list_none() {
        assert_eq!(normalize_domain_list(None), None);
    }

    #[test]
    fn test_normalize_domain_list_empty() {
        assert_eq!(normalize_domain_list(Some(vec![])), None);
    }

    #[test]
    fn test_normalize_domain_list_normalizes_and_filters() {
        let input = Some(vec![
            "Example.COM".to_string(),
            ".test.org.".to_string(),
            "".to_string(),
        ]);
        let expected = Some(vec!["example.com".to_string(), "test.org".to_string()]);
        assert_eq!(normalize_domain_list(input), expected);
    }

    #[test]
    fn test_normalize_domain_list_all_empty_items() {
        let input = Some(vec!["".to_string(), ".".to_string(), "..".to_string()]);
        assert_eq!(normalize_domain_list(input), None);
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
