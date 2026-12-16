//! A bucket stays active until its last in-flight fetch completes or is cancelled.
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

#[derive(Clone, Default)]
pub(in crate::vault) struct Activity(Arc<Mutex<BTreeMap<String, usize>>>);

pub(super) struct Fetch<'a> {
    activity: &'a Activity,
    bucket: &'a str,
}

impl Activity {
    pub(super) fn start<'a>(&'a self, bucket: &'a str) -> Fetch<'a> {
        *self.0.lock().unwrap().entry(bucket.to_owned()).or_default() += 1;
        Fetch {
            activity: self,
            bucket,
        }
    }

    pub(in crate::vault) fn buckets(&self) -> Vec<String> {
        self.0.lock().unwrap().keys().cloned().collect()
    }
}

impl Drop for Fetch<'_> {
    fn drop(&mut self) {
        let mut counts = self.activity.0.lock().unwrap();
        if let Some(count) = counts.get_mut(self.bucket) {
            *count -= 1;
            if *count == 0 {
                counts.remove(self.bucket);
            }
        }
    }
}

#[test]
fn tracks_overlapping_requests_and_cancellation() {
    let activity = Activity::default();
    let first = activity.start("a");
    let second = activity.start("a");
    let third = activity.start("b");
    drop(first);
    assert_eq!(activity.buckets(), ["a", "b"]);
    drop((second, third));
    assert!(activity.buckets().is_empty());
}
