use litepulse_verify::consensus::HeadAuthority;

#[test]
fn one_process_slot_across_adapter_types_and_threads() {
    let start = std::sync::Barrier::new(2);
    {
        let (left, right) = std::thread::scope(|scope| {
            let left = scope.spawn(|| {
                start.wait();
                HeadAuthority::take(())
            });
            start.wait();
            let right = HeadAuthority::take(false);
            (left.join().expect("first take"), right)
        });
        assert_ne!(left.is_some(), right.is_some());
    }
    assert!(HeadAuthority::take(()).is_none());
    assert!(HeadAuthority::take(false).is_none());
}
