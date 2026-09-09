use kiwidefender::{Defender, Input};
use serde_json::{json, Value};
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

#[test]
fn conformance_and_admission() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../testdata/protection/conformance.json"
    ))
    .unwrap();
    let policy = serde_json::to_vec(&fixture["policy"]).unwrap();
    let input = |i: usize| -> Input {
        serde_json::from_value(fixture["cases"][i]["input"].clone()).unwrap()
    };
    let fresh = || Defender::with_clock("test-app", || 1_700_000_000).unwrap();
    let d = fresh();
    assert_eq!(d.decide(&input(0)).status, 503);
    d.activate(&policy).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let result = d.decide(&serde_json::from_value(case["input"].clone()).unwrap());
        assert_eq!(
            result.status as u64,
            case["status"].as_u64().unwrap(),
            "{}",
            case["name"]
        );
        assert_eq!(
            result.reason,
            case["reason"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
    let raw: Value = serde_json::from_str(include_str!(
        "../../../testdata/protection/policy-json.json"
    ))
    .unwrap();
    for case in raw["cases"].as_array().unwrap() {
        let d = fresh();
        d.activate(&policy).unwrap();
        let valid = case["valid"].as_bool().unwrap();
        assert_eq!(
            d.activate(case["json"].as_str().unwrap().as_bytes())
                .is_ok(),
            valid,
            "{}",
            case["name"]
        );
        assert_eq!(d.decide(&input(0)).generation, if valid { 2 } else { 1 });
    }
    let mut observe = fixture["policy"].clone();
    observe["mode"] = json!("observe");
    observe["generation"] = json!(2);
    d.activate(&serde_json::to_vec(&observe).unwrap()).unwrap();
    assert_eq!(d.decide(&input(4)).outcome, "would_block");
    assert_eq!(d.decide(&input(12)).status, 401);
    assert_eq!(d.decide(&input(14)).status, 403);
    let mut quota = fixture["policy"].clone();
    quota["rate"]["limit"] = json!(2);
    let limited = Arc::new(fresh());
    limited
        .activate(&serde_json::to_vec(&quota).unwrap())
        .unwrap();
    let workers: Vec<_> = (0..100)
        .map(|_| {
            let d = Arc::clone(&limited);
            let input = input(0);
            std::thread::spawn(move || usize::from(d.decide(&input).allowed))
        })
        .collect();
    assert_eq!(
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .sum::<usize>(),
        2
    );
    quota["generation"] = json!(2);
    limited
        .activate(&serde_json::to_vec(&quota).unwrap())
        .unwrap();
    assert_eq!(limited.decide(&input(0)).retry_after, 60);
    assert!(limited
        .guard(&input(9), || panic!("denied callback ran"))
        .is_err());
    // No runtime needed: these factories return immediately ready futures.
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let tool = input(9);
    let mut denied =
        Box::pin(limited.guard_async(&tool, || async { panic!("denied async callback ran") }));
    assert!(matches!(denied.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
    let d = fresh();
    d.activate(&policy).unwrap();
    assert_eq!(d.guard(&tool, || 42).unwrap(), 42);
    let called = std::cell::Cell::new(false);
    let mut admitted = Box::pin(d.guard_async(&tool, || {
        called.set(true);
        async { 43 }
    }));
    assert!(!called.get());
    assert!(matches!(
        admitted.as_mut().poll(&mut cx),
        Poll::Ready(Ok(43))
    ));
    assert!(called.get());
    for _ in 0..1100 {
        d.decide(&input(0));
    }
    assert_eq!(d.drain_events().len(), 1024);
    assert_eq!(d.dropped_events(), 78);
    assert!(d.drain_events().is_empty());
}
