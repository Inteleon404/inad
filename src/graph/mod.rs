//! Relationship graph and attack-path analysis.
//!
//! Builds directed edges from the normalised snapshot (group membership,
//! access-control relationships, delegation, GPO links) and searches for the
//! shortest paths from non-privileged accounts to privileged targets. Every
//! edge cites the relationship it came from; nothing is inferred beyond the
//! collected data (no local admin rights, sessions or nested group
//! resolution across domains).

use crate::objects::model::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

/// A directed relationship edge.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphEdge {
    /// Source node (SID or GUID).
    pub source: String,
    /// Target node.
    pub target: String,
    /// Edge kind: `MemberOf`, `AllowedToDelegate`, `AllowedToAct`, `GPLink`,
    /// `DCSync`, or the access-control relationship name (`GenericAll`, ...).
    pub kind: String,
    /// Human-readable summary.
    pub detail: String,
}

/// A privilege-escalation path from a non-privileged account to a target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttackPath {
    pub start: String,
    pub start_name: String,
    pub goal: String,
    pub goal_name: String,
    /// The relationships that make up the path, in order.
    pub steps: Vec<GraphEdge>,
    /// Number of relationships.
    pub length: usize,
}

/// The constructed graph.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Graph {
    pub edges: Vec<GraphEdge>,
    /// Node id → display name.
    pub nodes: BTreeMap<String, String>,
}

/// Longest path searched. Paths beyond this are too long to act on.
const MAX_DEPTH: usize = 6;
/// Accounts evaluated as path starts, nearest to a privileged target first.
const MAX_STARTS: usize = 5000;

impl Graph {
    /// Build from a snapshot.
    pub fn build(snapshot: &AdSnapshot) -> Self {
        let mut nodes: BTreeMap<String, String> = BTreeMap::new();
        let mut edges: Vec<GraphEdge> = Vec::new();

        // Membership: member → group.
        for group in &snapshot.groups {
            add_node(&mut nodes, snapshot, &group.base.object_identifier);
            if let Some(members) = snapshot
                .index
                .group_members
                .get(&group.base.object_identifier)
            {
                for dn in members {
                    if let Some(member) = snapshot.index.by_dn(dn) {
                        add_node(&mut nodes, snapshot, &member.object_identifier);
                        edges.push(GraphEdge {
                            source: member.object_identifier.clone(),
                            target: group.base.object_identifier.clone(),
                            kind: "MemberOf".to_string(),
                            detail: format!(
                                "member of {} ({})",
                                group.sam_account_name, group.base.object_identifier
                            ),
                        });
                    }
                }
            }
        }

        for user in &snapshot.users {
            add_object_edges(
                &mut nodes,
                &mut edges,
                snapshot,
                &user.base,
                &format!("user {}", user.sam_account_name),
            );
            for spn in &user.allowed_to_delegate_to {
                if let Some(target) = spn_target(snapshot, spn) {
                    add_node(&mut nodes, snapshot, &target);
                    edges.push(GraphEdge {
                        source: user.base.object_identifier.clone(),
                        target,
                        kind: "AllowedToDelegate".to_string(),
                        detail: format!("delegates to {}", spn),
                    });
                }
            }
        }
        for group in &snapshot.groups {
            add_object_edges(
                &mut nodes,
                &mut edges,
                snapshot,
                &group.base,
                &format!("group {}", group.sam_account_name),
            );
        }
        for computer in &snapshot.computers {
            add_object_edges(
                &mut nodes,
                &mut edges,
                snapshot,
                &computer.base,
                &format!("computer {}", computer.sam_account_name),
            );
            for principal in &computer.allowed_to_act {
                add_node(&mut nodes, snapshot, &principal.object_identifier);
                edges.push(GraphEdge {
                    source: principal.object_identifier.clone(),
                    target: computer.base.object_identifier.clone(),
                    kind: "AllowedToAct".to_string(),
                    detail: format!("allowed to act on {}", computer.sam_account_name),
                });
            }
            for spn in &computer.allowed_to_delegate_to {
                if let Some(target) = spn_target(snapshot, spn) {
                    add_node(&mut nodes, snapshot, &target);
                    edges.push(GraphEdge {
                        source: computer.base.object_identifier.clone(),
                        target,
                        kind: "AllowedToDelegate".to_string(),
                        detail: format!("delegates to {}", spn),
                    });
                }
            }
        }
        for ou in &snapshot.ous {
            add_object_edges(
                &mut nodes,
                &mut edges,
                snapshot,
                &ou.base,
                &format!("OU {}", ou.base.name),
            );
            for link in &ou.linked_gpos {
                if snapshot
                    .gpos
                    .iter()
                    .any(|g| g.base.object_identifier == link.guid)
                {
                    add_node(&mut nodes, snapshot, &link.guid);
                    edges.push(GraphEdge {
                        source: ou.base.object_identifier.clone(),
                        target: link.guid.clone(),
                        kind: "GPLink".to_string(),
                        detail: format!("links GPO {}", link.guid),
                    });
                }
            }
        }
        for gpo in &snapshot.gpos {
            add_object_edges(
                &mut nodes,
                &mut edges,
                snapshot,
                &gpo.base,
                &format!("GPO {}", gpo.display_name),
            );
        }
        if let Some(domain) = snapshot.domains.first() {
            add_object_edges(
                &mut nodes,
                &mut edges,
                snapshot,
                &domain.base,
                "the domain object",
            );
        }

        edges.sort_by(|a, b| {
            a.source
                .cmp(&b.source)
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.kind.cmp(&b.kind))
        });
        edges.dedup_by(|a, b| a.source == b.source && a.target == b.target && a.kind == b.kind);
        Graph { edges, nodes }
    }

    /// Shortest escalation paths from non-privileged accounts to privileged
    /// targets, shortest first, at most `max_paths`.
    ///
    /// An account is a start when it is a non-privileged user or computer
    /// that can reach a privileged target in at most [`MAX_DEPTH`] steps;
    /// group membership counts as a step, so the usual
    /// user → group → control chain is found. A reverse search from the
    /// privileged targets first marks every node by its distance to the
    /// nearest target, and the per-account search only visits marked nodes.
    pub fn attack_paths(&self, snapshot: &AdSnapshot, max_paths: usize) -> Vec<AttackPath> {
        if max_paths == 0 {
            return Vec::new();
        }
        let privileged = privileged_targets(snapshot);
        let mut adjacency: HashMap<&str, Vec<&GraphEdge>> = HashMap::new();
        let mut predecessors: HashMap<&str, Vec<&str>> = HashMap::new();
        for edge in &self.edges {
            adjacency
                .entry(edge.source.as_str())
                .or_default()
                .push(edge);
            predecessors
                .entry(edge.target.as_str())
                .or_default()
                .push(edge.source.as_str());
        }

        // Distance from each node to the nearest privileged target.
        let mut distance: HashMap<&str, usize> = HashMap::new();
        let mut queue: VecDeque<(&str, usize)> = VecDeque::new();
        for target in &privileged {
            distance.insert(target.as_str(), 0);
            queue.push_back((target.as_str(), 0));
        }
        while let Some((node, hops)) = queue.pop_front() {
            if hops >= MAX_DEPTH {
                continue;
            }
            for source in predecessors.get(node).into_iter().flatten() {
                if !distance.contains_key(*source) {
                    distance.insert(source, hops + 1);
                    queue.push_back((source, hops + 1));
                }
            }
        }

        let mut starts: Vec<(&str, usize)> = distance
            .iter()
            .filter(|(id, _)| {
                matches!(snapshot.index.object_type(id), Some("User" | "Computer"))
                    && !privileged.contains(**id)
            })
            .map(|(id, hops)| (*id, *hops))
            .collect();
        // Nearest accounts first; a pathological domain is cut off, not searched forever.
        starts.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
        starts.truncate(MAX_STARTS);

        let mut paths: Vec<AttackPath> = Vec::new();
        let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
        for (start, _) in starts {
            // Breadth-first search from one account; the first time a node is
            // reached is along a shortest path.
            let mut parent: HashMap<&str, (&str, &GraphEdge)> = HashMap::new();
            let mut queue: VecDeque<(&str, usize)> = VecDeque::new();
            queue.push_back((start, 0));
            let mut visited: HashSet<&str> = HashSet::new();
            while let Some((node, depth)) = queue.pop_front() {
                if !visited.insert(node) {
                    continue;
                }
                if depth >= MAX_DEPTH {
                    continue;
                }
                for edge in adjacency.get(node).into_iter().flatten() {
                    let target = edge.target.as_str();
                    // Only nodes that can still reach a privileged target.
                    if !distance.contains_key(target) || visited.contains(target) {
                        continue;
                    }
                    parent.entry(target).or_insert((node, edge));
                    if privileged.contains(target) {
                        if seen_pairs.insert((start.to_string(), target.to_string())) {
                            paths.push(reconstruct(start, target, &parent, &self.nodes));
                        }
                    } else {
                        queue.push_back((target, depth + 1));
                    }
                }
            }
        }
        paths.sort_by(|a, b| {
            a.length
                .cmp(&b.length)
                .then_with(|| a.start_name.cmp(&b.start_name))
                .then_with(|| a.goal_name.cmp(&b.goal_name))
        });
        paths.truncate(max_paths);
        paths
    }

    /// Number of distinct edges.
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Number of nodes.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }
}

/// Register a node with a readable name the first time it is seen.
fn add_node(nodes: &mut BTreeMap<String, String>, snapshot: &AdSnapshot, id: &str) {
    nodes.entry(id.to_string()).or_insert_with(|| {
        if snapshot.domain_sid.as_deref() == Some(id) {
            return snapshot.domain.to_ascii_uppercase();
        }
        match snapshot.index.object_type(id) {
            Some("Group") => snapshot
                .groups
                .iter()
                .find(|g| g.base.object_identifier == id)
                .map(|g| g.sam_account_name.clone())
                .unwrap_or_else(|| id.to_string()),
            Some("Computer") => snapshot
                .computers
                .iter()
                .find(|c| c.base.object_identifier == id)
                .map(|c| c.sam_account_name.trim_end_matches('$').to_string())
                .unwrap_or_else(|| id.to_string()),
            _ => snapshot.principal_display_name(id),
        }
    });
}

/// Register an object and one edge per access-control relationship on it.
///
/// On the domain object, the three replication rights become one `DCSync`
/// edge for each principal holding both rights a domain-controller sync
/// needs (`GetChanges` and `GetChangesAll`); one of them alone is no path.
fn add_object_edges(
    nodes: &mut BTreeMap<String, String>,
    edges: &mut Vec<GraphEdge>,
    snapshot: &AdSnapshot,
    base: &AdBase,
    label: &str,
) {
    add_node(nodes, snapshot, &base.object_identifier);
    let on_domain = base.object_type == "Domain";
    for ace in &base.aces {
        add_node(nodes, snapshot, &ace.principal_sid);
        if on_domain
            && matches!(
                ace.right_name.as_str(),
                "GetChanges" | "GetChangesAll" | "GetChangesInFilteredSet"
            )
        {
            continue;
        }
        edges.push(GraphEdge {
            source: ace.principal_sid.clone(),
            target: base.object_identifier.clone(),
            kind: ace.right_name.clone(),
            detail: format!(
                "{} {} ({}){}",
                ace.right_name,
                label,
                base.object_identifier,
                if ace.is_inherited { ", inherited" } else { "" }
            ),
        });
    }
    if on_domain {
        for sid in sync_principals(base) {
            edges.push(GraphEdge {
                source: sid.clone(),
                target: base.object_identifier.clone(),
                kind: "DCSync".to_string(),
                detail: format!(
                    "DCSync {} ({}): GetChanges and GetChangesAll",
                    base.object_identifier, label
                ),
            });
        }
    }
}

/// Principals holding both replication rights of a domain-controller sync.
pub fn sync_principals(base: &AdBase) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for ace in &base.aces {
        if ace.right_name == "GetChangesAll"
            && !out.contains(&ace.principal_sid)
            && base
                .aces
                .iter()
                .any(|a| a.principal_sid == ace.principal_sid && a.right_name == "GetChanges")
        {
            out.push(ace.principal_sid.clone());
        }
    }
    out.sort();
    out
}

/// The account behind an SPN, if it was collected.
fn spn_target(snapshot: &AdSnapshot, spn: &str) -> Option<String> {
    snapshot
        .spn_index
        .iter()
        .find(|e| e.spn.eq_ignore_ascii_case(spn))
        .map(|e| e.account_sid.clone())
}

fn reconstruct(
    start: &str,
    goal: &str,
    parent: &HashMap<&str, (&str, &GraphEdge)>,
    names: &BTreeMap<String, String>,
) -> AttackPath {
    let mut steps = Vec::new();
    let mut cursor = goal;
    while let Some((prev, edge)) = parent.get(cursor) {
        steps.push((*edge).clone());
        cursor = prev;
    }
    steps.reverse();
    AttackPath {
        start: start.to_string(),
        start_name: names
            .get(start)
            .cloned()
            .unwrap_or_else(|| start.to_string()),
        goal: goal.to_string(),
        goal_name: names.get(goal).cloned().unwrap_or_else(|| goal.to_string()),
        length: steps.len(),
        steps,
    }
}

/// Accounts, groups and computers that are privileged targets, plus the
/// domain object itself: replicating it (DCSync) yields every credential.
pub fn privileged_targets(snapshot: &AdSnapshot) -> HashSet<String> {
    let mut set = crate::rules::privileged_principals(snapshot);
    for computer in &snapshot.computers {
        if computer.high_value {
            set.insert(computer.base.object_identifier.clone());
        }
    }
    if let Some(domain) = &snapshot.domain_sid {
        set.insert(domain.clone());
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::finalize;

    fn user(sid: &str, name: &str) -> AdUser {
        AdUser {
            base: AdBase {
                object_identifier: sid.to_string(),
                object_type: "User".into(),
                distinguished_name: format!("CN={},DC=lab,DC=corp", name),
                ..Default::default()
            },
            sam_account_name: name.to_string(),
            ..Default::default()
        }
    }

    fn group(sid: &str, name: &str, members: Vec<&str>, aces: Vec<Ace>) -> AdGroup {
        AdGroup {
            base: AdBase {
                object_identifier: sid.to_string(),
                object_type: "Group".into(),
                distinguished_name: format!("CN={},DC=lab,DC=corp", name),
                aces,
                ..Default::default()
            },
            sam_account_name: name.to_string(),
            members: members
                .iter()
                .map(|m| format!("CN={},DC=lab,DC=corp", m))
                .collect(),
            ..Default::default()
        }
    }

    fn ace(sid: &str, right: &str) -> Ace {
        Ace {
            principal_sid: sid.to_string(),
            principal_type: "User".into(),
            right_name: right.to_string(),
            is_inherited: false,
        }
    }

    fn snap() -> AdSnapshot {
        let mut s = AdSnapshot {
            domain: "LAB.CORP".into(),
            domain_sid: Some("S-1-5-21-1-2-3".into()),
            ..Default::default()
        };
        s.users.push(user("S-1-5-21-1-2-3-1105", "helpdesk1"));
        s.users.push(user("S-1-5-21-1-2-3-1106", "admin"));
        // `finalize` derives high value from adminCount; the flag is what a
        // real directory reports for a protected account.
        s.users[1].admin_count = true;
        // The Helpdesk group has full control over the admin account.
        s.users[1].base.aces = vec![ace("S-1-5-21-1-2-3-1104", "GenericAll")];
        s.users.push(user("S-1-5-21-1-2-3-1107", "operator"));
        s.groups.push(group(
            "S-1-5-21-1-2-3-1104",
            "Helpdesk",
            vec!["helpdesk1"],
            vec![],
        ));
        s.groups
            .push(group("S-1-5-21-1-2-3-512", "Domain Admins", vec![], vec![]));
        s.groups[1].high_value = true;
        s.groups[1].base.aces = vec![ace("S-1-5-21-1-2-3-1107", "GenericWrite")];
        finalize(&mut s);
        s
    }

    #[test]
    fn graph_builds_membership_and_control_edges() {
        let g = Graph::build(&snap());
        // Three users and two groups.
        assert_eq!(g.node_count(), 5);
        assert!(g
            .edges
            .iter()
            .any(|e| e.kind == "MemberOf" && e.target == "S-1-5-21-1-2-3-1104"));
        assert!(g
            .edges
            .iter()
            .any(|e| e.kind == "GenericAll" && e.target == "S-1-5-21-1-2-3-1106"));
        assert_eq!(g.edge_count(), 3);
    }

    #[test]
    fn attack_path_through_group_membership() {
        let s = snap();
        let g = Graph::build(&s);
        let paths = g.attack_paths(&s, 10);
        // operator → Domain Admins, and helpdesk1 → Helpdesk → admin: an
        // account whose only relationship is a membership is a start too.
        assert_eq!(paths.len(), 2);
        let first = &paths[0];
        assert_eq!(first.length, 1);
        assert_eq!(first.start_name, "operator@LAB.CORP");
        assert_eq!(first.goal_name, "Domain Admins");
        let via_group = paths
            .iter()
            .find(|p| p.goal_name == "admin@LAB.CORP")
            .unwrap();
        assert_eq!(via_group.length, 2);
        assert_eq!(via_group.start_name, "helpdesk1@LAB.CORP");
        assert_eq!(via_group.steps[0].kind, "MemberOf");
        assert_eq!(via_group.steps[1].kind, "GenericAll");
        assert!(via_group.steps[0].detail.contains("Helpdesk"));
    }

    #[test]
    fn attack_path_skips_directly_privileged_sources() {
        let mut s = snap();
        // A privileged account that also controls another privileged object
        // is not an escalation path.
        s.groups[1]
            .base
            .aces
            .push(ace("S-1-5-21-1-2-3-1106", "GenericAll"));
        let g = Graph::build(&s);
        let paths = g.attack_paths(&s, 10);
        assert!(paths.iter().all(|p| p.start != "S-1-5-21-1-2-3-1106"));
        // Groups are not starts either: their rights belong to their members.
        assert!(paths.iter().all(|p| p.start != "S-1-5-21-1-2-3-1104"));
    }

    #[test]
    fn delegation_edges_resolve_through_the_spn_index() {
        let mut s = AdSnapshot::default();
        s.users.push(user("S-1-5-21-1-2-3-1105", "svc"));
        s.computers.push(AdComputer {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1108".into(),
                object_type: "Computer".into(),
                ..Default::default()
            },
            sam_account_name: "WEB01$".into(),
            spns: vec!["HOST/web01".into()],
            ..Default::default()
        });
        s.users[0].allowed_to_delegate_to = vec!["HOST/web01".into()];
        finalize(&mut s);
        let g = Graph::build(&s);
        assert!(g
            .edges
            .iter()
            .any(|e| e.kind == "AllowedToDelegate" && e.target == "S-1-5-21-1-2-3-1108"));
    }

    #[test]
    fn no_paths_without_control() {
        let mut s = snap();
        s.users[1].base.aces.clear();
        s.groups[1].base.aces.clear();
        let g = Graph::build(&s);
        assert!(g.attack_paths(&s, 10).is_empty());
    }

    #[test]
    fn max_paths_is_respected() {
        let s = snap();
        let g = Graph::build(&s);
        assert_eq!(g.attack_paths(&s, 1).len(), 1);
        assert!(g.attack_paths(&s, 0).is_empty());
    }
}
