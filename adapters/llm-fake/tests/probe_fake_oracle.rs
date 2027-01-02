#![forbid(unsafe_code)]

//! Room-1 verifier oracle for offline [`FakeInferenceProbeAdapter`].

use hexcore_ports::inference_probe::{
    AltSvcCapability, GzipAcceptDisposition, InferenceProbePort, ProbeFinding, UnverifiedContractId,
};
use hexcore_ports::model::ModelPortError;
use llm_fake::probe_fake::FakeInferenceProbeAdapter;

#[test]
fn fake_probe_returns_scripted_findings_and_rejects_unscripted_contracts() {
    let mut fake = FakeInferenceProbeAdapter::new();
    assert!(matches!(
        fake.probe_contract(UnverifiedContractId::FwResponses01),
        Err(ModelPortError::UnsupportedCapability(
            "unscripted_probe_contract"
        ))
    ));

    fake.insert(
        UnverifiedContractId::UcFw05,
        ProbeFinding {
            contract_id: UnverifiedContractId::UcFw05,
            status: 200,
            verified: true,
            alt_svc: AltSvcCapability::AdvertisedH3(String::from("h3=\":443\"; ma=86400")),
            gzip: Some(GzipAcceptDisposition::Accepted),
            observed_keys: vec![String::from("data")],
            detail: String::from("ok"),
        },
    );
    let f = fake
        .probe_contract(UnverifiedContractId::UcFw05)
        .expect("fake hit");
    assert!(f.verified);
    assert_eq!(f.gzip, Some(GzipAcceptDisposition::Accepted));
    assert!(matches!(f.alt_svc, AltSvcCapability::AdvertisedH3(_)));

    fake.insert(
        UnverifiedContractId::FwDeployment02,
        ProbeFinding {
            contract_id: UnverifiedContractId::FwDeployment02,
            status: 200,
            verified: true,
            alt_svc: AltSvcCapability::NotAdvertised,
            gzip: None,
            observed_keys: vec![String::from("context_length")],
            detail: String::from("deployment"),
        },
    );
    let d = fake
        .probe_contract(UnverifiedContractId::FwDeployment02)
        .expect("deployment hit");
    assert_eq!(d.observed_keys, vec![String::from("context_length")]);
    assert!(matches!(
        fake.probe_contract(UnverifiedContractId::FwResponses01),
        Err(ModelPortError::UnsupportedCapability(
            "unscripted_probe_contract"
        ))
    ));
}
