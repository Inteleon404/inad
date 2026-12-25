//! Analysis over a collected snapshot.
//!
//! One entry point for everything derived from the directory data: the
//! Kerberos and ADCS assessments, the misconfiguration rules and the attack
//! paths. The collection run and the `analyze`, `report` and `export`
//! subcommands all go through [`analyze`], so a re-opened session yields the
//! same results as the original run.

use crate::adcs::AdcsAssessment;
use crate::graph::{AttackPath, Graph};
use crate::kerberos::KerberosAssessment;
use crate::objects::model::AdSnapshot;
use crate::rules::Finding;

/// Maximum number of attack paths kept in a report.
pub const MAX_ATTACK_PATHS: usize = 100;

/// Everything derived from a snapshot.
#[derive(Debug, Clone, Default)]
pub struct Analysis {
    pub kerberos: KerberosAssessment,
    pub adcs: AdcsAssessment,
    pub findings: Vec<Finding>,
    pub graph: Graph,
    pub attack_paths: Vec<AttackPath>,
}

/// Run every analysis over the snapshot. `kdcs` are the KDCs found by DNS
/// discovery, recorded with the Kerberos assessment.
pub fn analyze(snapshot: &AdSnapshot, kdcs: Vec<String>) -> Analysis {
    let kerberos = crate::kerberos::assess(snapshot, kdcs);
    let adcs = crate::adcs::assess(snapshot);
    let findings =
        crate::rules::run_all(snapshot, &kerberos, &adcs, snapshot.domain_sid.as_deref());
    let graph = Graph::build(snapshot);
    let attack_paths = graph.attack_paths(snapshot, MAX_ATTACK_PATHS);
    Analysis {
        kerberos,
        adcs,
        findings,
        graph,
        attack_paths,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::model::{AdBase, AdDomain, AdUser};

    #[test]
    fn analysis_derives_everything_from_the_snapshot() {
        let mut s = AdSnapshot {
            domain: "LAB.CORP".into(),
            domain_sid: Some("S-1-5-21-1-2-3".into()),
            ..Default::default()
        };
        s.domains.push(AdDomain {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3".into(),
                ..Default::default()
            },
            name: "LAB.CORP".into(),
            lockout_threshold: Some(0),
            ..Default::default()
        });
        s.users.push(AdUser {
            base: AdBase {
                object_identifier: "S-1-5-21-1-2-3-1105".into(),
                ..Default::default()
            },
            sam_account_name: "svc".into(),
            enabled: true,
            dont_require_preauth: true,
            ..Default::default()
        });
        crate::objects::finalize(&mut s);
        let a = analyze(&s, vec!["dc01.lab.corp:88".into()]);
        assert_eq!(a.kerberos.asrep_roastable.len(), 1);
        assert_eq!(a.kerberos.kdcs.len(), 1);
        assert_eq!(a.adcs.template_count, 0);
        assert!(a.findings.iter().any(|f| f.id == "AUTH-01"));
        assert!(a.findings.iter().any(|f| f.id == "POLICY-01"));
        assert_eq!(a.attack_paths.len(), 0);
        assert!(a.graph.node_count() >= 2);
    }

    #[test]
    fn empty_snapshot_yields_no_findings() {
        let a = analyze(&AdSnapshot::default(), vec![]);
        assert!(a.findings.is_empty());
        assert!(a.attack_paths.is_empty());
    }
}
