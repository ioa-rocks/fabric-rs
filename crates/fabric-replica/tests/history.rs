mod support;
use anyhow::{Result, bail};
use fabric_replica::{Feed, MAX_PAGE, MAX_PAYLOAD, MAX_RECORDS, Page, Scope};
use support::{SCOPE, open, project};

#[test]
fn only_pinned_endpoints_and_consistent_prefixes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut a, writer) = open(dir.path(), "writer", 4096)?;
    let (mut b, mirror) = open(dir.path(), "mirror", 4096)?;
    let zero = mirror.status(&b)?.local;
    let tx = a.transaction()?;
    let one = writer.record(&tx, b"1")?;
    writer.record(&tx, b"2")?;
    tx.commit()?;
    let page = writer.page(&a, "mirror", zero)?;
    let gap = writer.page(&a, "mirror", one)?;
    assert!(mirror.receive(&mut b, "writer", &gap, project).is_err());
    assert!(mirror.receive(&mut b, "stranger", &page, project).is_err());
    assert!(writer.page(&a, "stranger", zero).is_err());
    assert!(mirror.record(&*b.transaction()?, b"local").is_err());
    assert!(Feed::open(&b, SCOPE, "writer", "mirror", 4096).is_err());
    for scope in [
        Scope {
            resource: "other",
            ..SCOPE
        },
        Scope {
            incarnation: "new",
            ..SCOPE
        },
        Scope {
            source: "other",
            ..SCOPE
        },
    ] {
        let mut db = rusqlite::Connection::open_in_memory()?;
        let other = Feed::open(&db, scope, "mirror", "mirror", 4096)?;
        assert!(
            other
                .receive(&mut db, scope.source, &page, |_, _, _| unreachable!())
                .is_err()
        );
    }
    assert!(
        Feed::open(
            &b,
            Scope {
                incarnation: "new",
                ..SCOPE
            },
            "mirror",
            "mirror",
            4096
        )
        .is_err()
    );
    let ack = mirror.receive(&mut b, "writer", &page, project)?;
    assert_eq!(mirror.receive(&mut b, "writer", &page, project)?, ack);
    assert!(writer.confirm(&a, "mirror", &page, one).is_err());
    assert!(writer.confirm(&a, "other", &page, ack).is_err());
    writer.confirm(&a, "mirror", &page, ack)?;
    assert!(writer.page(&a, "mirror", zero).is_err());

    let fork = tempfile::tempdir()?;
    let (mut c, other) = open(fork.path(), "writer", 4096)?;
    let tx = c.transaction()?;
    other.record(&tx, b"1")?;
    other.record(&tx, b"different")?;
    tx.commit()?;
    assert!(other.page(&c, "mirror", ack).is_err());
    let conflicting = other.page(&c, "mirror", zero)?;
    assert!(
        mirror
            .receive(&mut b, "writer", &conflicting, project)
            .is_err()
    );
    assert_eq!(mirror.status(&b)?.local, ack);
    Ok(())
}

#[test]
fn quota_and_application_failure_roll_back_the_entire_page() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut a, writer) = open(dir.path(), "writer", 4096)?;
    let tx = a.transaction()?;
    writer.record(&tx, b"one")?;
    writer.record(&tx, b"two")?;
    tx.commit()?;
    for budget in [40, 4096] {
        let dir = tempfile::tempdir()?;
        let (mut b, mirror) = open(dir.path(), "mirror", budget)?;
        let page = writer.page(&a, "mirror", mirror.status(&b)?.local)?;
        let err = mirror
            .receive(&mut b, "writer", &page, |tx, rev, body| {
                project(tx, rev, body)?;
                if rev == 2 {
                    bail!("rejected mutation");
                }
                Ok(())
            })
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            if budget == 40 {
                "replica budget exhausted"
            } else {
                "rejected mutation"
            }
        );
        let state = mirror.status(&b)?;
        assert_eq!(state.last_error, Some(err.to_string()));
        assert_eq!((state.local.revision, state.used), (0, 0));
        assert_eq!(
            b.query_row("SELECT count(*) FROM projection", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
        assert_eq!(writer.status(&a)?.confirmed.unwrap().revision, 0);
        if budget == 4096 {
            mirror.receive(&mut b, "writer", &page, project)?;
            assert!(mirror.status(&b)?.last_error.is_none());
        }
    }
    Ok(())
}

#[test]
fn paging_and_corruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut a, writer) = open(dir.path(), "writer", 1_000_000)?;
    let (mut b, mirror) = open(dir.path(), "mirror", 1_000_000)?;
    let tx = a.transaction()?;
    for _ in 0..MAX_RECORDS {
        writer.record(&tx, b"tiny")?;
    }
    for _ in 0..2 {
        writer.record(&tx, &vec![7; MAX_PAYLOAD])?;
    }
    assert!(writer.record(&tx, &vec![0; MAX_PAYLOAD + 1]).is_err());
    tx.commit()?;
    let start = mirror.status(&b)?.local;
    let bytes = writer.page(&a, "mirror", start)?.encode();
    for n in 0..bytes.len() {
        assert!(Page::decode(&bytes[..n]).is_err());
    }
    let mut corrupt = bytes.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(Page::decode(&corrupt).is_err());
    corrupt[4..12].copy_from_slice(&i64::MAX.to_be_bytes());
    assert!(Page::decode(&corrupt).is_err());
    assert!(Page::decode(&vec![0; MAX_PAGE + 1]).is_err());
    for n in 0..3 {
        let page = writer.page(&a, "mirror", mirror.status(&b)?.local)?;
        assert!(page.encode().len() <= MAX_PAGE);
        let received = Page::decode(&page.encode())?;
        let ack = mirror.receive(&mut b, "writer", &received, project)?;
        assert_eq!(ack.revision, MAX_RECORDS as i64 + n);
        writer.confirm(&a, "mirror", &page, ack)?;
    }
    assert_eq!(writer.status(&a)?.local, mirror.status(&b)?.local);
    Ok(())
}

#[test]
fn no_export_before_commit_and_audit_detects_local_damage() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut db, writer) = open(dir.path(), "writer", 4096)?;
    let zero = writer.status(&db)?.local;
    assert!(writer.record(&db, b"no transaction").is_err());
    let tx = db.transaction()?;
    let head = writer.record(&tx, b"original")?;
    assert!(writer.page(&tx, "mirror", zero).is_err());
    tx.commit()?;
    assert_eq!(writer.audit(&db)?, head);
    db.execute(
        "UPDATE replica_changes SET payload=X'ff' WHERE revision=1",
        [],
    )?;
    assert!(writer.audit(&db).is_err());
    assert!(writer.page(&db, "mirror", zero).is_err());
    Ok(())
}

#[test]
fn compact_only_confirmed_prefix_and_resume_from_the_exact_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut a, writer) = open(dir.path(), "writer", 4096)?;
    let (mut b, mirror) = open(dir.path(), "mirror", 4096)?;
    let zero = mirror.status(&b)?.local;
    let tx = a.transaction()?;
    let first = writer.record(&tx, b"first")?;
    tx.commit()?;
    let page = writer.page(&a, "mirror", zero)?;
    let tx = b.transaction()?;
    mirror.apply_in(&tx, "writer", &page, |r, bytes| project(&tx, r, bytes))?;
    assert_eq!(mirror.compact(&tx)?, first);
    tx.commit()?;
    let tx = a.transaction()?;
    let second = writer.record(&tx, b"second")?;
    assert_eq!(writer.compact(&tx)?, zero);
    tx.commit()?;
    let tx = a.transaction()?;
    writer.confirm(&tx, "mirror", &page, first)?;
    assert_eq!(writer.compact(&tx)?, first);
    tx.rollback()?;
    assert_eq!(writer.base(&a)?, zero);
    let tx = a.transaction()?;
    writer.confirm(&tx, "mirror", &page, first)?;
    writer.compact(&tx)?;
    tx.commit()?;
    drop((a, b));
    let (mut a, writer) = open(dir.path(), "writer", 4096)?;
    let (mut b, mirror) = open(dir.path(), "mirror", 4096)?;
    assert_eq!(writer.audit(&a)?, second);
    assert_eq!(mirror.audit(&b)?, first);
    assert!(writer.page(&a, "mirror", zero).is_err());
    assert!(mirror.receive(&mut b, "writer", &page, project).is_err());
    let page = writer.page(&a, "mirror", first)?;
    let ack = mirror.receive(&mut b, "writer", &page, project)?;
    let tx = a.transaction()?;
    writer.confirm(&tx, "mirror", &page, ack)?;
    writer.compact(&tx)?;
    assert_eq!(writer.record(&tx, b"third")?.revision, 3);
    tx.commit()?;
    assert_eq!(writer.audit(&a)?.revision, 3);
    Ok(())
}

#[test]
fn lost_ack_after_mirror_compaction_and_explicit_teardown() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut a, writer) = open(dir.path(), "writer", 4096)?;
    let (mut b, mirror) = open(dir.path(), "mirror", 4096)?;
    let zero = mirror.status(&b)?.local;
    let tx = a.transaction()?;
    let end = writer.record(&tx, b"one")?;
    tx.commit()?;
    let page = writer.page(&a, "mirror", zero)?;
    let tx = b.transaction()?;
    mirror.apply_in(&tx, "writer", &page, |r, data| project(&tx, r, data))?;
    mirror.compact(&tx)?;
    tx.commit()?;
    drop(b);

    let (mut b, mirror) = open(dir.path(), "mirror", 4096)?;
    let retry = writer.page(&a, "mirror", mirror.status(&b)?.local)?;
    assert!(retry.is_empty());
    assert_eq!(writer.status(&a)?.confirmed, Some(zero));
    let ack = mirror.receive(&mut b, "writer", &Page::decode(&retry.encode())?, project)?;
    let tx = a.transaction()?;
    writer.confirm(&tx, "mirror", &retry, ack)?;
    assert_eq!(writer.compact(&tx)?, end);
    tx.commit()?;
    assert_eq!(writer.status(&a)?.used, 0);
    let tx = b.transaction()?;
    mirror.forget(&tx)?;
    tx.commit()?;
    assert!(Feed::resume(&b, SCOPE, "mirror", "mirror", 4096).is_err());
    Ok(())
}
