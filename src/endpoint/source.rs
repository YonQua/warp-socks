// 对应 lib/domain/endpoints.sh：候选归一化、内置候选池、以及按 last_good/
// 冷却状态排序候选列表的逻辑。

use std::collections::HashSet;
use std::net::IpAddr;

use super::JsonFileEndpointStore;

/// 内置默认 endpoint 候选池。地址限定在 Cloudflare Zero Trust 官方公布的
/// `162.159.193.0/24`，并覆盖官方 WireGuard UDP 主端口与回退端口，避免所有
/// 候选都穿过同一条 `:2408` 网络路径。
const BUILTIN_CANDIDATES: &[&str] = &[
    "162.159.193.5:2408",
    "162.159.193.9:500",
    "162.159.193.8:1701",
    "162.159.193.3:4500",
    "162.159.193.7:2408",
    "162.159.193.47:500",
    "162.159.193.10:1701",
    "162.159.193.11:4500",
];

/// 归一化单个 endpoint：`host[:port]`，IPv6 归一化为 `[host]:port`；缺省端口 2408。
/// 对应 lib/domain/endpoints.sh: normalize_endpoint_value。
#[must_use]
pub fn normalize_endpoint(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (host, port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        (host.to_string(), after.strip_prefix(':').unwrap_or(""))
    } else if let Some(idx) = trimmed.rfind(':') {
        (trimmed[..idx].to_string(), &trimmed[idx + 1..])
    } else {
        (trimmed.to_string(), "")
    };

    if host.is_empty() {
        return None;
    }
    let port = if port.is_empty() { "2408" } else { port };
    let port_num: u16 = port.parse().ok().filter(|&p| p >= 1)?;

    Some(format_endpoint(&host, port_num))
}

fn format_endpoint(host: &str, port: u16) -> String {
    let looks_like_ipv6 = host
        .parse::<IpAddr>()
        .map(|ip| ip.is_ipv6())
        .unwrap_or(false)
        || host.contains(':');
    if looks_like_ipv6 {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn dedup_preserve_order(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|item| seen.insert(item.clone()))
        .collect()
}

/// 有手工候选（`ENDPOINT_CANDIDATES` 环境变量，逗号分隔）就用手工候选，否则
/// 退回内置候选池，对应 lib/domain/endpoints.sh: build_endpoint_candidate_file
/// 里的来源选择。
#[must_use]
pub fn candidate_pool(manual_csv: &str) -> Vec<String> {
    let manual = dedup_preserve_order(manual_csv.split(',').filter_map(normalize_endpoint));
    if manual.is_empty() {
        dedup_preserve_order(BUILTIN_CANDIDATES.iter().map(|s| (*s).to_string()))
    } else {
        manual
    }
}

/// 按 last_good 优先、未冷却在前/冷却中在后排序候选列表，对应
/// lib/domain/endpoints.sh: reorder_endpoint_candidates。
#[must_use]
pub fn plan_candidates(pool: Vec<String>, store: &JsonFileEndpointStore) -> Vec<String> {
    plan_from(pool, store, None)
}

pub(crate) fn plan_from(
    pool: Vec<String>,
    store: &JsonFileEndpointStore,
    cursor: Option<&str>,
) -> Vec<String> {
    let mut merged = Vec::new();
    if let Some(last_good) = store.last_good().filter(|endpoint| pool.contains(endpoint)) {
        merged.push(last_good);
    }
    merged.extend(pool);
    let merged = dedup_preserve_order(merged);

    let (mut ready, mut cooling): (Vec<_>, Vec<_>) = merged
        .into_iter()
        .partition(|ep| !store.is_cooling_down(ep));
    // 续试只改变组内顺序，不能让冷却端点插队。
    if let Some(cursor) = cursor {
        for group in [&mut ready, &mut cooling] {
            if let Some(i) = group.iter().position(|ep| ep == cursor) {
                group.rotate_left(i);
                break;
            }
        }
    }
    ready.into_iter().chain(cooling).collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn normalizes_host_port_and_defaults_port() {
        assert_eq!(
            normalize_endpoint("1.1.1.1:2408").as_deref(),
            Some("1.1.1.1:2408")
        );
        assert_eq!(
            normalize_endpoint("1.1.1.1").as_deref(),
            Some("1.1.1.1:2408")
        );
        assert_eq!(
            normalize_endpoint("[2606:4700::1111]:2408").as_deref(),
            Some("[2606:4700::1111]:2408")
        );
        // 裸 IPv6（不带 []）没有可靠的端口分隔位置——shell 版本同样不支持，
        // 只支持带端口时用 [] 包裹的形式。
        assert_eq!(normalize_endpoint("  "), None);
        assert_eq!(normalize_endpoint("host:0"), None);
    }

    #[test]
    fn plan_candidates_puts_last_good_first_and_cooling_down_last() {
        let pool = candidate_pool("1.1.1.1:2408,2.2.2.2:2408,3.3.3.3:2408");
        let dir = tempfile::tempdir().unwrap();
        let mut store =
            JsonFileEndpointStore::load(dir.path().join("endpoint-state.json")).unwrap();
        store.record_success("3.3.3.3:2408").unwrap();
        store
            .mark_cooldown("1.1.1.1:2408", Duration::from_secs(60))
            .unwrap();

        let plan = plan_candidates(pool, &store);
        assert_eq!(plan, vec!["3.3.3.3:2408", "2.2.2.2:2408", "1.1.1.1:2408"]);
    }

    #[test]
    fn plan_candidates_ignores_last_good_outside_current_pool() {
        let pool = candidate_pool("2.2.2.2:2408,3.3.3.3:2408");
        let dir = tempfile::tempdir().unwrap();
        let mut store =
            JsonFileEndpointStore::load(dir.path().join("endpoint-state.json")).unwrap();
        store.record_success("1.1.1.1:2408").unwrap();

        assert_eq!(
            plan_candidates(pool, &store),
            vec!["2.2.2.2:2408", "3.3.3.3:2408"]
        );
    }

    #[test]
    fn built_in_pool_has_address_and_port_diversity() {
        let pool = candidate_pool("");
        let ports = pool
            .iter()
            .filter_map(|endpoint| endpoint.rsplit_once(':'))
            .map(|(_, port)| port)
            .collect::<HashSet<_>>();
        assert_eq!(ports, HashSet::from(["2408", "500", "1701", "4500"]));
        assert!(pool
            .iter()
            .all(|endpoint| endpoint.starts_with("162.159.193.")));
    }
}
