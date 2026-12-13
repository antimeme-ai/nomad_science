//! Single-writer SQLite WAL catalog actor with exclusive lock, atomic `.tmp` staging, and full read/write APIs.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, bounded};
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;

use crate::ids::{DetectorId, DocId, FindingId, RunId, ScopeKind};
use crate::number::SourceChannel;
use crate::registry::RegistryKind;
use crate::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictError, VerdictKind};

const BATCH_FLUSH_SIZE: usize = 500;
const BATCH_IDLE_MS: u64 = 250;
const MAX_PAGE_ERROR_DETAIL: usize = 256;
const CHECKPOINT_EVERY_COMMITS: u32 = 20;

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("BLAKE3 collision detected for DocId {0:?}")]
    ContentHashCollision(DocId),
    #[error("catalog is locked by another process")]
    LockedByAnotherProcess,
    #[error("invalid finding record: {0}")]
    InvalidFinding(#[from] VerdictError),
    #[error("slab integrity mismatch on readback for {0:?} tier {1}")]
    SlabReadbackCorrupt(DocId, u8),
    #[error("slab not found for {0:?} tier {1}")]
    SlabNotFound(DocId, u8),
    #[error("corrupt enum stored in SQLite column {0}")]
    CorruptCatalogRow(&'static str),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("catalog writer thread disconnected")]
    Disconnected,
    #[error("sticky background batch write error: {0}")]
    StickyWriteFailure(String),
}

#[derive(Clone, Debug)]
pub struct DocumentUpsert {
    pub doc_id: DocId,
    pub content_blake3: [u8; 32],
    pub mime_kind: u8,
    pub ingest_state: u8,
    pub ir_schema_ver: u16,
    pub ingest_engine_ver: u32,
    pub has_supp_files: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageErrorRecord {
    pub doc_id: DocId,
    pub page_idx: u32,
    pub stage: u8,
    pub failure_code: u16,
    pub detail: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectorRunRecord {
    pub doc_id: DocId,
    pub detector_id: DetectorId,
    pub detector_ver: u32,
    pub config_blake3: [u8; 32],
    pub run_id: RunId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryVersionRecord {
    pub kind: RegistryKind,
    pub source_blake3: [u8; 32],
    pub row_count: u64,
    pub reject_count: u64,
    pub built_unix_ns: i64,
}

#[derive(Clone, Debug, Default)]
pub struct FindingFilter {
    pub doc_id: Option<DocId>,
    pub public_only: bool,
    pub latest_per_finding_id: bool,
}

enum WriteMsg {
    UpsertDoc(DocumentUpsert),
    CommitSlab {
        doc_id: DocId,
        tier: u8,
        tmp_path: PathBuf,
        final_path: PathBuf,
        shard_dir: PathBuf,
        byte_len: u64,
        crc32c: u32,
    },
    RecordFinding(Box<FindingRecord>),
    RecordPageError(PageErrorRecord),
    RecordDetectorRun(DetectorRunRecord),
    RecordRegistryVersion(RegistryVersionRecord),
    BeginRun {
        tool_semver: u32,
        ir_schema_ver: u16,
        config_blake3: [u8; 32],
        reply: Sender<Result<RunId, CatalogError>>,
    },
    Flush(Sender<Result<(), CatalogError>>),
    IsIngested {
        doc_id: DocId,
        ir_schema_ver: u16,
        ingest_engine_ver: u32,
        reply: Sender<Result<bool, CatalogError>>,
    },
    IsDetectorCurrent {
        doc_id: DocId,
        detector_id: DetectorId,
        detector_ver: u32,
        config_blake3: [u8; 32],
        reply: Sender<Result<bool, CatalogError>>,
    },
    GetSlabMeta {
        doc_id: DocId,
        tier: u8,
        reply: Sender<Result<Option<(u64, u32)>, CatalogError>>,
    },
    QueryFindings {
        filter: FindingFilter,
        reply: Sender<Result<Vec<FindingRecord>, CatalogError>>,
    },
    QueryPageErrors {
        doc_id: DocId,
        reply: Sender<Result<Vec<PageErrorRecord>, CatalogError>>,
    },
    GetRegistryVersion {
        kind: RegistryKind,
        reply: Sender<Result<Option<RegistryVersionRecord>, CatalogError>>,
    },
    QueryDocCount(Sender<Result<u64, CatalogError>>),
    QueryFindingCount(Sender<Result<u64, CatalogError>>),
    Shutdown(Sender<Result<(), CatalogError>>),
}

#[derive(Debug)]
pub struct CatalogHandle {
    root_dir: PathBuf,
    tx: Sender<WriteMsg>,
    tmp_seq: AtomicU64,
    _lock_file: File,
    worker: Option<JoinHandle<()>>,
}

fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos().min(i64::MAX as u128) as i64)
}

fn init_schema(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;

         CREATE TABLE IF NOT EXISTS runs (
             run_id INTEGER PRIMARY KEY AUTOINCREMENT,
             tool_semver INTEGER NOT NULL,
             ir_schema_ver INTEGER NOT NULL,
             config_blake3 BLOB NOT NULL,
             started_unix_ns INTEGER NOT NULL
         );

         CREATE TABLE IF NOT EXISTS documents (
             doc_hi INTEGER NOT NULL,
             doc_lo INTEGER NOT NULL,
             content_blake3 BLOB NOT NULL UNIQUE,
             mime_kind INTEGER NOT NULL,
             ingest_state INTEGER NOT NULL,
             ir_schema_ver INTEGER NOT NULL,
             ingest_engine_ver INTEGER NOT NULL,
             has_supp_files INTEGER NOT NULL,
             PRIMARY KEY (doc_hi, doc_lo)
         );

         CREATE TABLE IF NOT EXISTS doc_slabs (
             doc_hi INTEGER NOT NULL,
             doc_lo INTEGER NOT NULL,
             tier INTEGER NOT NULL,
             byte_len INTEGER NOT NULL,
             crc32c INTEGER NOT NULL,
             PRIMARY KEY (doc_hi, doc_lo, tier),
             FOREIGN KEY (doc_hi, doc_lo) REFERENCES documents(doc_hi, doc_lo)
         );

         CREATE TABLE IF NOT EXISTS detector_runs (
             doc_hi INTEGER NOT NULL,
             doc_lo INTEGER NOT NULL,
             detector_id INTEGER NOT NULL,
             detector_ver INTEGER NOT NULL,
             config_blake3 BLOB NOT NULL,
             run_id INTEGER NOT NULL,
             PRIMARY KEY (doc_hi, doc_lo, detector_id),
             FOREIGN KEY (doc_hi, doc_lo) REFERENCES documents(doc_hi, doc_lo),
             FOREIGN KEY (run_id) REFERENCES runs(run_id)
         );

         CREATE TABLE IF NOT EXISTS page_errors (
             doc_hi INTEGER NOT NULL,
             doc_lo INTEGER NOT NULL,
             page_idx INTEGER NOT NULL,
             stage INTEGER NOT NULL,
             failure_code INTEGER NOT NULL,
             detail BLOB NOT NULL,
             PRIMARY KEY (doc_hi, doc_lo, page_idx, stage),
             FOREIGN KEY (doc_hi, doc_lo) REFERENCES documents(doc_hi, doc_lo)
         );

         CREATE TABLE IF NOT EXISTS findings (
             finding_hi INTEGER NOT NULL,
             finding_lo INTEGER NOT NULL,
             run_id INTEGER NOT NULL,
             scope_kind INTEGER NOT NULL,
             scope_hi INTEGER NOT NULL,
             scope_lo INTEGER NOT NULL,
             detector_id INTEGER NOT NULL,
             epistemic_class INTEGER NOT NULL,
             verdict INTEGER NOT NULL,
             undecidable_reason INTEGER NOT NULL,
             severity INTEGER NOT NULL,
             confidence_q16 INTEGER NOT NULL,
             page_idx INTEGER NOT NULL,
             x0 REAL NOT NULL,
             y0 REAL NOT NULL,
             x1 REAL NOT NULL,
             y1 REAL NOT NULL,
             source_channel INTEGER NOT NULL,
             byte_start INTEGER NOT NULL,
             byte_end INTEGER NOT NULL,
             witness_blob BLOB NOT NULL,
             PRIMARY KEY (finding_hi, finding_lo, run_id),
             FOREIGN KEY (run_id) REFERENCES runs(run_id)
         );

         CREATE TABLE IF NOT EXISTS registry_versions (
             registry_id INTEGER PRIMARY KEY,
             source_blake3 BLOB NOT NULL,
             row_count INTEGER NOT NULL,
             reject_count INTEGER NOT NULL,
             built_unix_ns INTEGER NOT NULL
         );",
    )
}

fn maybe_checkpoint(conn: &Connection, commits_since_ckpt: &mut u32) {
    *commits_since_ckpt = commits_since_ckpt.saturating_add(1);
    if *commits_since_ckpt >= CHECKPOINT_EVERY_COMMITS {
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        *commits_since_ckpt = 0;
    }
}

fn flush_batch(
    conn: &mut Connection,
    pending: &mut Vec<WriteMsg>,
    commits_since_ckpt: &mut u32,
) -> Result<(), CatalogError> {
    if pending.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction()?;
    for msg in pending.drain(..) {
        match msg {
            WriteMsg::UpsertDoc(doc) => {
                let (hi, lo) = doc.doc_id.hi_lo();
                let existing: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT content_blake3 FROM documents WHERE doc_hi = ?1 AND doc_lo = ?2",
                        params![hi, lo],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(prev) = existing
                    && prev.as_slice() != doc.content_blake3.as_slice()
                {
                    return Err(CatalogError::ContentHashCollision(doc.doc_id));
                }
                tx.execute(
                    "INSERT INTO documents
                     (doc_hi, doc_lo, content_blake3, mime_kind, ingest_state, ir_schema_ver, ingest_engine_ver, has_supp_files)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(doc_hi, doc_lo) DO UPDATE SET
                       ingest_state = excluded.ingest_state,
                       ir_schema_ver = excluded.ir_schema_ver,
                       ingest_engine_ver = excluded.ingest_engine_ver,
                       has_supp_files = excluded.has_supp_files",
                    params![
                        hi,
                        lo,
                        doc.content_blake3.as_slice(),
                        i64::from(doc.mime_kind),
                        i64::from(doc.ingest_state),
                        i64::from(doc.ir_schema_ver),
                        i64::from(doc.ingest_engine_ver),
                        i64::from(u8::from(doc.has_supp_files)),
                    ],
                )?;
            }
            WriteMsg::CommitSlab {
                doc_id,
                tier,
                tmp_path,
                final_path,
                shard_dir,
                byte_len,
                crc32c,
            } => {
                // Serialized inside the single writer actor so FS bytes and DB metadata never diverge.
                let rename_res = (|| -> Result<(), std::io::Error> {
                    if tier == 0 && final_path.exists() {
                        // Write-once base slab: discard duplicate staged tmp cleanly.
                        let _ = fs::remove_file(&tmp_path);
                    } else {
                        fs::rename(&tmp_path, &final_path)?;
                        let dir_fd = File::open(&shard_dir)?;
                        dir_fd.sync_all()?;
                    }
                    Ok(())
                })();
                if let Err(e) = rename_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(CatalogError::Io(e));
                }
                let (hi, lo) = doc_id.hi_lo();
                tx.execute(
                    "INSERT INTO doc_slabs (doc_hi, doc_lo, tier, byte_len, crc32c)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(doc_hi, doc_lo, tier) DO UPDATE SET
                       byte_len = excluded.byte_len,
                       crc32c = excluded.crc32c",
                    params![hi, lo, i64::from(tier), byte_len as i64, i64::from(crc32c)],
                )?;
            }
            WriteMsg::RecordFinding(f) => {
                f.validate()?;
                let (fhi, flo) = f.finding_id.hi_lo();
                let (shi, slo) = DocId(f.scope_id).hi_lo();
                tx.execute(
                    "INSERT INTO findings
                     (finding_hi, finding_lo, run_id, scope_kind, scope_hi, scope_lo, detector_id,
                      epistemic_class, verdict, undecidable_reason, severity, confidence_q16,
                      page_idx, x0, y0, x1, y1, source_channel, byte_start, byte_end, witness_blob)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)
                     ON CONFLICT(finding_hi, finding_lo, run_id) DO UPDATE SET
                       epistemic_class = excluded.epistemic_class,
                       verdict = excluded.verdict,
                       undecidable_reason = excluded.undecidable_reason,
                       severity = excluded.severity,
                       confidence_q16 = excluded.confidence_q16,
                       witness_blob = excluded.witness_blob",
                    params![
                        fhi,
                        flo,
                        f.run_id.0 as i64,
                        i64::from(f.scope_kind as u8),
                        shi,
                        slo,
                        i64::from(f.detector_id.0),
                        i64::from(f.epistemic_class as u8),
                        i64::from(f.verdict as u8),
                        i64::from(f.undecidable_reason as u16),
                        i64::from(f.severity),
                        i64::from(f.confidence_q16),
                        i64::from(f.page_idx),
                        f64::from(f.bbox[0]),
                        f64::from(f.bbox[1]),
                        f64::from(f.bbox[2]),
                        f64::from(f.bbox[3]),
                        i64::from(f.source_channel as u8),
                        i64::from(f.byte_start),
                        i64::from(f.byte_end),
                        f.witness_blob.as_slice(),
                    ],
                )?;
            }
            WriteMsg::RecordPageError(e) => {
                let (hi, lo) = e.doc_id.hi_lo();
                let capped = &e.detail[..e.detail.len().min(MAX_PAGE_ERROR_DETAIL)];
                tx.execute(
                    "INSERT INTO page_errors (doc_hi, doc_lo, page_idx, stage, failure_code, detail)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(doc_hi, doc_lo, page_idx, stage) DO UPDATE SET
                       failure_code = excluded.failure_code,
                       detail = excluded.detail",
                    params![
                        hi,
                        lo,
                        i64::from(e.page_idx),
                        i64::from(e.stage),
                        i64::from(e.failure_code),
                        capped,
                    ],
                )?;
            }
            WriteMsg::RecordDetectorRun(dr) => {
                let (hi, lo) = dr.doc_id.hi_lo();
                tx.execute(
                    "INSERT INTO detector_runs (doc_hi, doc_lo, detector_id, detector_ver, config_blake3, run_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(doc_hi, doc_lo, detector_id) DO UPDATE SET
                       detector_ver = excluded.detector_ver,
                       config_blake3 = excluded.config_blake3,
                       run_id = excluded.run_id",
                    params![
                        hi,
                        lo,
                        i64::from(dr.detector_id.0),
                        i64::from(dr.detector_ver),
                        dr.config_blake3.as_slice(),
                        dr.run_id.0 as i64,
                    ],
                )?;
            }
            WriteMsg::RecordRegistryVersion(rv) => {
                tx.execute(
                    "INSERT INTO registry_versions (registry_id, source_blake3, row_count, reject_count, built_unix_ns)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(registry_id) DO UPDATE SET
                       source_blake3 = excluded.source_blake3,
                       row_count = excluded.row_count,
                       reject_count = excluded.reject_count,
                       built_unix_ns = excluded.built_unix_ns",
                    params![
                        i64::from(rv.kind as u16),
                        rv.source_blake3.as_slice(),
                        rv.row_count as i64,
                        rv.reject_count as i64,
                        rv.built_unix_ns,
                    ],
                )?;
            }
            _ => {}
        }
    }
    tx.commit()?;
    maybe_checkpoint(conn, commits_since_ckpt);
    Ok(())
}

fn query_findings_sql(
    conn: &Connection,
    filter: &FindingFilter,
) -> Result<Vec<FindingRecord>, CatalogError> {
    let base_sql = if filter.latest_per_finding_id {
        "SELECT f.finding_hi, f.finding_lo, f.run_id, f.scope_kind, f.scope_hi, f.scope_lo,
                f.detector_id, f.epistemic_class, f.verdict, f.undecidable_reason, f.severity,
                f.confidence_q16, f.page_idx, f.x0, f.y0, f.x1, f.y1, f.source_channel,
                f.byte_start, f.byte_end, f.witness_blob
         FROM findings f
         INNER JOIN (
             SELECT finding_hi, finding_lo, MAX(run_id) AS max_run
             FROM findings GROUP BY finding_hi, finding_lo
         ) m ON f.finding_hi = m.finding_hi AND f.finding_lo = m.finding_lo AND f.run_id = m.max_run"
    } else {
        "SELECT finding_hi, finding_lo, run_id, scope_kind, scope_hi, scope_lo,
                detector_id, epistemic_class, verdict, undecidable_reason, severity,
                confidence_q16, page_idx, x0, y0, x1, y1, source_channel,
                byte_start, byte_end, witness_blob
         FROM findings"
    };

    let mut stmt = conn.prepare(base_sql)?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, i64>(7)?,
            r.get::<_, i64>(8)?,
            r.get::<_, i64>(9)?,
            r.get::<_, i64>(10)?,
            r.get::<_, i64>(11)?,
            r.get::<_, i64>(12)?,
            r.get::<_, f64>(13)?,
            r.get::<_, f64>(14)?,
            r.get::<_, f64>(15)?,
            r.get::<_, f64>(16)?,
            r.get::<_, i64>(17)?,
            r.get::<_, i64>(18)?,
            r.get::<_, i64>(19)?,
            r.get::<_, Vec<u8>>(20)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (
            fhi, flo, run_id, sk, shi, slo, det, ec, vd, ur, sev, conf, page, x0, y0, x1, y1, sc,
            bs, be, wb,
        ) = row?;
        let scope_kind = ScopeKind::from_u8(sk as u8)
            .ok_or(CatalogError::CorruptCatalogRow("scope_kind"))?;
        let scope_id = DocId::from_hi_lo(shi, slo).0;
        let epistemic_class = EpistemicClass::from_u8(ec as u8)
            .ok_or(CatalogError::CorruptCatalogRow("epistemic_class"))?;
        let verdict = VerdictKind::from_u8(vd as u8)
            .ok_or(CatalogError::CorruptCatalogRow("verdict"))?;
        let undecidable_reason = UndecidableReason::from_u16(ur as u16)
            .ok_or(CatalogError::CorruptCatalogRow("undecidable_reason"))?;
        let source_channel = SourceChannel::from_u8(sc as u8)
            .ok_or(CatalogError::CorruptCatalogRow("source_channel"))?;

        let rec = FindingRecord::new(
            FindingId::from_hi_lo(fhi, flo),
            RunId(run_id as u64),
            scope_kind,
            scope_id,
            DetectorId(det as u16),
            epistemic_class,
            verdict,
            undecidable_reason,
            sev as u8,
            conf as u16,
            page as u32,
            [x0 as f32, y0 as f32, x1 as f32, y1 as f32],
            source_channel,
            bs as u32,
            be as u32,
            wb,
        )?;
        if let Some(target_doc) = filter.doc_id
            && (rec.scope_kind != ScopeKind::Document || rec.scope_id != target_doc.0)
        {
            continue;
        }
        if filter.public_only && !rec.is_public_eligible() {
            continue;
        }
        out.push(rec);
    }
    Ok(out)
}

fn writer_loop(mut conn: Connection, rx: Receiver<WriteMsg>) {
    let mut pending: Vec<WriteMsg> = Vec::with_capacity(BATCH_FLUSH_SIZE);
    let mut commits_since_ckpt: u32 = 0;
    let mut sticky_err: Option<String> = None;

    let do_flush = |conn: &mut Connection,
                        pending: &mut Vec<WriteMsg>,
                        commits_since_ckpt: &mut u32,
                        sticky_err: &mut Option<String>|
     -> Result<(), CatalogError> {
        if let Some(err_msg) = sticky_err.take() {
            pending.clear();
            return Err(CatalogError::StickyWriteFailure(err_msg));
        }
        flush_batch(conn, pending, commits_since_ckpt)
    };

    loop {
        let msg = if pending.is_empty() {
            match rx.recv() {
                Ok(m) => m,
                Err(_) => break,
            }
        } else {
            match rx.recv_timeout(Duration::from_millis(BATCH_IDLE_MS)) {
                Ok(m) => m,
                Err(RecvTimeoutError::Timeout) => {
                    if sticky_err.is_none()
                        && let Err(e) = flush_batch(&mut conn, &mut pending, &mut commits_since_ckpt)
                    {
                        sticky_err = Some(e.to_string());
                    }
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let _ = flush_batch(&mut conn, &mut pending, &mut commits_since_ckpt);
                    break;
                }
            }
        };

        match msg {
            WriteMsg::UpsertDoc(_)
            | WriteMsg::CommitSlab { .. }
            | WriteMsg::RecordFinding(_)
            | WriteMsg::RecordPageError(_)
            | WriteMsg::RecordDetectorRun(_)
            | WriteMsg::RecordRegistryVersion(_) => {
                pending.push(msg);
                if pending.len() >= BATCH_FLUSH_SIZE
                    && sticky_err.is_none()
                    && let Err(e) = flush_batch(&mut conn, &mut pending, &mut commits_since_ckpt)
                {
                    sticky_err = Some(e.to_string());
                }
            }
            WriteMsg::BeginRun {
                tool_semver,
                ir_schema_ver,
                config_blake3,
                reply,
            } => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err)
                    .and_then(|()| {
                        conn.execute(
                            "INSERT INTO runs (tool_semver, ir_schema_ver, config_blake3, started_unix_ns)
                             VALUES (?1, ?2, ?3, ?4)",
                            params![
                                i64::from(tool_semver),
                                i64::from(ir_schema_ver),
                                config_blake3.as_slice(),
                                now_unix_ns(),
                            ],
                        )?;
                        Ok(RunId(conn.last_insert_rowid() as u64))
                    });
                let _ = reply.send(res);
            }
            WriteMsg::Flush(reply) => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err);
                let _ = reply.send(res);
            }
            WriteMsg::IsIngested {
                doc_id,
                ir_schema_ver,
                ingest_engine_ver,
                reply,
            } => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err)
                    .and_then(|()| {
                        let (hi, lo) = doc_id.hi_lo();
                        let found: Option<(i64, i64)> = conn
                            .query_row(
                                "SELECT ir_schema_ver, ingest_engine_ver FROM documents WHERE doc_hi = ?1 AND doc_lo = ?2",
                                params![hi, lo],
                                |r| Ok((r.get(0)?, r.get(1)?)),
                            )
                            .optional()?;
                        Ok(found
                            == Some((i64::from(ir_schema_ver), i64::from(ingest_engine_ver))))
                    });
                let _ = reply.send(res);
            }
            WriteMsg::IsDetectorCurrent {
                doc_id,
                detector_id,
                detector_ver,
                config_blake3,
                reply,
            } => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err)
                    .and_then(|()| {
                        let (hi, lo) = doc_id.hi_lo();
                        let found: Option<(i64, Vec<u8>)> = conn
                            .query_row(
                                "SELECT detector_ver, config_blake3 FROM detector_runs
                                 WHERE doc_hi = ?1 AND doc_lo = ?2 AND detector_id = ?3",
                                params![hi, lo, i64::from(detector_id.0)],
                                |r| Ok((r.get(0)?, r.get(1)?)),
                            )
                            .optional()?;
                        Ok(found.is_some_and(|(v, cfg)| {
                            v == i64::from(detector_ver) && cfg.as_slice() == config_blake3.as_slice()
                        }))
                    });
                let _ = reply.send(res);
            }
            WriteMsg::GetSlabMeta { doc_id, tier, reply } => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err)
                    .and_then(|()| {
                        let (hi, lo) = doc_id.hi_lo();
                        let found: Option<(i64, i64)> = conn
                            .query_row(
                                "SELECT byte_len, crc32c FROM doc_slabs
                                 WHERE doc_hi = ?1 AND doc_lo = ?2 AND tier = ?3",
                                params![hi, lo, i64::from(tier)],
                                |r| Ok((r.get(0)?, r.get(1)?)),
                            )
                            .optional()?;
                        Ok(found.map(|(l, c)| (l.max(0) as u64, c as u32)))
                    });
                let _ = reply.send(res);
            }
            WriteMsg::QueryFindings { filter, reply } => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err)
                    .and_then(|()| query_findings_sql(&conn, &filter));
                let _ = reply.send(res);
            }
            WriteMsg::QueryPageErrors { doc_id, reply } => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err)
                    .and_then(|()| {
                        let (hi, lo) = doc_id.hi_lo();
                        let mut stmt = conn.prepare(
                            "SELECT page_idx, stage, failure_code, detail FROM page_errors
                             WHERE doc_hi = ?1 AND doc_lo = ?2 ORDER BY page_idx, stage",
                        )?;
                        let rows = stmt.query_map(params![hi, lo], |r| {
                            Ok(PageErrorRecord {
                                doc_id,
                                page_idx: r.get::<_, i64>(0)? as u32,
                                stage: r.get::<_, i64>(1)? as u8,
                                failure_code: r.get::<_, i64>(2)? as u16,
                                detail: r.get::<_, Vec<u8>>(3)?,
                            })
                        })?;
                        let mut out = Vec::new();
                        for row in rows {
                            out.push(row?);
                        }
                        Ok(out)
                    });
                let _ = reply.send(res);
            }
            WriteMsg::GetRegistryVersion { kind, reply } => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err)
                    .and_then(|()| {
                        let found: Option<(Vec<u8>, i64, i64, i64)> = conn
                            .query_row(
                                "SELECT source_blake3, row_count, reject_count, built_unix_ns
                                 FROM registry_versions WHERE registry_id = ?1",
                                params![i64::from(kind as u16)],
                                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                            )
                            .optional()?;
                        match found {
                            None => Ok(None),
                            Some((sb, rc, rej, ts)) => {
                                let arr: [u8; 32] = sb
                                    .try_into()
                                    .map_err(|_| CatalogError::CorruptCatalogRow("source_blake3"))?;
                                Ok(Some(RegistryVersionRecord {
                                    kind,
                                    source_blake3: arr,
                                    row_count: rc.max(0) as u64,
                                    reject_count: rej.max(0) as u64,
                                    built_unix_ns: ts,
                                }))
                            }
                        }
                    });
                let _ = reply.send(res);
            }
            WriteMsg::QueryDocCount(reply) => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err)
                    .and_then(|()| {
                        let cnt: i64 =
                            conn.query_row("SELECT COUNT(*) FROM documents", [], |r| r.get(0))?;
                        Ok(cnt.max(0) as u64)
                    });
                let _ = reply.send(res);
            }
            WriteMsg::QueryFindingCount(reply) => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err)
                    .and_then(|()| {
                        let cnt: i64 =
                            conn.query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))?;
                        Ok(cnt.max(0) as u64)
                    });
                let _ = reply.send(res);
            }
            WriteMsg::Shutdown(reply) => {
                let res = do_flush(&mut conn, &mut pending, &mut commits_since_ckpt, &mut sticky_err);
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                let _ = reply.send(res);
                break;
            }
        }
    }
}

fn sweep_tmp_dir(tmp_dir: &Path) -> Result<(), std::io::Error> {
    if !tmp_dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(tmp_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            let _ = fs::remove_file(path);
        }
    }
    Ok(())
}

impl CatalogHandle {
    pub fn open(root_dir: &Path) -> Result<Self, CatalogError> {
        let slabs_dir = root_dir.join("slabs");
        let tmp_dir = slabs_dir.join(".tmp");
        fs::create_dir_all(&tmp_dir)?;

        // Acquire exclusive process lock before sweeping `.tmp` so concurrent openers cannot collide.
        let lock_path = root_dir.join("catalog.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        lock_file
            .try_lock()
            .map_err(|_| CatalogError::LockedByAnotherProcess)?;

        sweep_tmp_dir(&tmp_dir)?;

        let db_path = root_dir.join("catalog.sqlite");
        let conn = Connection::open(&db_path)?;
        init_schema(&conn)?;

        let (tx, rx) = bounded(4096);
        let worker = thread::Builder::new()
            .name("ns-catalog-writer".to_owned())
            .spawn(move || writer_loop(conn, rx))?;

        Ok(Self {
            root_dir: root_dir.to_path_buf(),
            tx,
            tmp_seq: AtomicU64::new(0),
            _lock_file: lock_file,
            worker: Some(worker),
        })
    }

    #[must_use]
    pub fn slab_path(&self, doc_id: DocId, tier: u8) -> PathBuf {
        let hex = doc_id.to_hex();
        let shard_dir = self.root_dir.join("slabs").join(&hex[..2]);
        let name = if tier == 0 {
            format!("{hex}.t0.nsdoc")
        } else {
            format!("{hex}.t{tier}.nsoverlay")
        };
        shard_dir.join(name)
    }

    pub fn begin_run(
        &self,
        tool_semver: u32,
        ir_schema_ver: u16,
        config_blake3: [u8; 32],
    ) -> Result<RunId, CatalogError> {
        let (reply, rx) = bounded(1);
        self.tx
            .send(WriteMsg::BeginRun {
                tool_semver,
                ir_schema_ver,
                config_blake3,
                reply,
            })
            .map_err(|_| CatalogError::Disconnected)?;
        rx.recv().map_err(|_| CatalogError::Disconnected)?
    }

    pub fn upsert_document(&self, doc: DocumentUpsert) -> Result<(), CatalogError> {
        self.tx
            .send(WriteMsg::UpsertDoc(doc))
            .map_err(|_| CatalogError::Disconnected)
    }

    pub fn write_slab_atomic(
        &self,
        run_id: RunId,
        doc_id: DocId,
        tier: u8,
        compressed_bytes: &[u8],
    ) -> Result<(), CatalogError> {
        let hex = doc_id.to_hex();
        let slabs_dir = self.root_dir.join("slabs");
        let shard_dir = slabs_dir.join(&hex[..2]);
        let created_new = !shard_dir.exists();
        fs::create_dir_all(&shard_dir)?;
        if created_new {
            let parent_fd = File::open(&slabs_dir)?;
            parent_fd.sync_all()?;
        }

        let final_path = self.slab_path(doc_id, tier);
        let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self.root_dir.join("slabs/.tmp").join(format!(
            "{}_{}_{}_{}.tmp",
            run_id.0,
            std::process::id(),
            seq,
            hex
        ));

        let stage_res = (|| -> Result<(), std::io::Error> {
            let mut f = File::create(&tmp_path)?;
            f.write_all(compressed_bytes)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = stage_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(CatalogError::Io(e));
        }

        let crc32c = crc32c::crc32c(compressed_bytes);
        self.tx
            .send(WriteMsg::CommitSlab {
                doc_id,
                tier,
                tmp_path,
                final_path,
                shard_dir,
                byte_len: compressed_bytes.len() as u64,
                crc32c,
            })
            .map_err(|_| CatalogError::Disconnected)
    }

    pub fn read_slab_bytes(&self, doc_id: DocId, tier: u8) -> Result<Vec<u8>, CatalogError> {
        let (reply, rx) = bounded(1);
        self.tx
            .send(WriteMsg::GetSlabMeta { doc_id, tier, reply })
            .map_err(|_| CatalogError::Disconnected)?;
        let Some((expected_len, expected_crc)) =
            rx.recv().map_err(|_| CatalogError::Disconnected)??
        else {
            return Err(CatalogError::SlabNotFound(doc_id, tier));
        };
        let bytes = fs::read(self.slab_path(doc_id, tier))?;
        if (bytes.len() as u64) != expected_len || crc32c::crc32c(&bytes) != expected_crc {
            return Err(CatalogError::SlabReadbackCorrupt(doc_id, tier));
        }
        Ok(bytes)
    }

    pub fn record_finding(&self, finding: FindingRecord) -> Result<(), CatalogError> {
        finding.validate()?;
        self.tx
            .send(WriteMsg::RecordFinding(Box::new(finding)))
            .map_err(|_| CatalogError::Disconnected)
    }

    pub fn record_page_error(&self, err: PageErrorRecord) -> Result<(), CatalogError> {
        self.tx
            .send(WriteMsg::RecordPageError(err))
            .map_err(|_| CatalogError::Disconnected)
    }

    pub fn record_detector_run(&self, rec: DetectorRunRecord) -> Result<(), CatalogError> {
        self.tx
            .send(WriteMsg::RecordDetectorRun(rec))
            .map_err(|_| CatalogError::Disconnected)
    }

    pub fn record_registry_version(&self, rec: RegistryVersionRecord) -> Result<(), CatalogError> {
        self.tx
            .send(WriteMsg::RecordRegistryVersion(rec))
            .map_err(|_| CatalogError::Disconnected)
    }

    pub fn is_ingested(
        &self,
        doc_id: DocId,
        ir_schema_ver: u16,
        ingest_engine_ver: u32,
    ) -> Result<bool, CatalogError> {
        let (reply, rx) = bounded(1);
        self.tx
            .send(WriteMsg::IsIngested {
                doc_id,
                ir_schema_ver,
                ingest_engine_ver,
                reply,
            })
            .map_err(|_| CatalogError::Disconnected)?;
        rx.recv().map_err(|_| CatalogError::Disconnected)?
    }

    pub fn is_detector_current(
        &self,
        doc_id: DocId,
        detector_id: DetectorId,
        detector_ver: u32,
        config_blake3: [u8; 32],
    ) -> Result<bool, CatalogError> {
        let (reply, rx) = bounded(1);
        self.tx
            .send(WriteMsg::IsDetectorCurrent {
                doc_id,
                detector_id,
                detector_ver,
                config_blake3,
                reply,
            })
            .map_err(|_| CatalogError::Disconnected)?;
        rx.recv().map_err(|_| CatalogError::Disconnected)?
    }

    pub fn query_findings(&self, filter: FindingFilter) -> Result<Vec<FindingRecord>, CatalogError> {
        let (reply, rx) = bounded(1);
        self.tx
            .send(WriteMsg::QueryFindings { filter, reply })
            .map_err(|_| CatalogError::Disconnected)?;
        rx.recv().map_err(|_| CatalogError::Disconnected)?
    }

    pub fn query_page_errors(&self, doc_id: DocId) -> Result<Vec<PageErrorRecord>, CatalogError> {
        let (reply, rx) = bounded(1);
        self.tx
            .send(WriteMsg::QueryPageErrors { doc_id, reply })
            .map_err(|_| CatalogError::Disconnected)?;
        rx.recv().map_err(|_| CatalogError::Disconnected)?
    }

    pub fn get_registry_version(
        &self,
        kind: RegistryKind,
    ) -> Result<Option<RegistryVersionRecord>, CatalogError> {
        let (reply, rx) = bounded(1);
        self.tx
            .send(WriteMsg::GetRegistryVersion { kind, reply })
            .map_err(|_| CatalogError::Disconnected)?;
        rx.recv().map_err(|_| CatalogError::Disconnected)?
    }

    pub fn flush(&self) -> Result<(), CatalogError> {
        let (reply, rx) = bounded(1);
        self.tx
            .send(WriteMsg::Flush(reply))
            .map_err(|_| CatalogError::Disconnected)?;
        rx.recv().map_err(|_| CatalogError::Disconnected)?
    }

    pub fn document_count(&self) -> Result<u64, CatalogError> {
        let (reply, rx) = bounded(1);
        self.tx
            .send(WriteMsg::QueryDocCount(reply))
            .map_err(|_| CatalogError::Disconnected)?;
        rx.recv().map_err(|_| CatalogError::Disconnected)?
    }

    pub fn finding_count(&self) -> Result<u64, CatalogError> {
        let (reply, rx) = bounded(1);
        self.tx
            .send(WriteMsg::QueryFindingCount(reply))
            .map_err(|_| CatalogError::Disconnected)?;
        rx.recv().map_err(|_| CatalogError::Disconnected)?
    }
}

impl Drop for CatalogHandle {
    fn drop(&mut self) {
        let (reply, rx) = bounded(1);
        if self.tx.send(WriteMsg::Shutdown(reply)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}
