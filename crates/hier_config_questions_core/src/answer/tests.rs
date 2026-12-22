use super::columnar::FlatRowBlock;
use super::*;
use crate::test_support::assert_table_parity;

fn node_metric_active_cols() -> Vec<AnswerColumn> {
    answer_columns! { "node": Str, "metric": Int, "active": Bool }
}

fn route_seg_cols() -> Vec<AnswerColumn> {
    answer_columns! { "node": Str, "vrf": Str, "metric": Int }
}

fn route_seg_chunks(
    schema: &Arc<RowSchema>,
) -> (Arc<ColumnarTable>, Arc<ColumnarTable>, AnswerTable) {
    let chunk_a = ColumnarTable::new(
        Arc::clone(schema),
        3,
        Box::new([
            ColumnarColumn::from_u32(
                vec![AnswerValue::from(5_u32), AnswerValue::from(10_u32)],
                vec![0, 1, 0],
            ),
            ColumnarColumn::rle(
                vec![2, 3],
                vec![AnswerValue::from("r1"), AnswerValue::from("r2")],
            ),
            ColumnarColumn::constant(AnswerValue::from("default"), 3),
        ]),
    );
    let chunk_b = ColumnarTable::new(
        Arc::clone(schema),
        2,
        Box::new([
            ColumnarColumn::from_u32(
                vec![AnswerValue::from(1_u32), AnswerValue::from(2_u32)],
                vec![0, 1],
            ),
            ColumnarColumn::constant(AnswerValue::from("r3"), 2),
            ColumnarColumn::constant(AnswerValue::from("default"), 2),
        ]),
    );
    let row_tbl = AnswerTable::new("routes", route_seg_cols()).with_rows(
        [("r1", 5_u32), ("r1", 10), ("r2", 5), ("r3", 1), ("r3", 2)]
            .into_iter()
            .map(|(n, m)| answer_row! { "node" => n, "vrf" => "default", "metric" => m })
            .collect(),
    );
    (chunk_a, chunk_b, row_tbl)
}

#[allow(clippy::cognitive_complexity)]
fn assert_segmented_ops(mut tbl: AnswerTable, row_tbl: &AnswerTable) {
    assert!(!tbl.is_empty());
    assert!(!tbl.is_materialized());
    assert_table_parity(&tbl, row_tbl);
    assert_eq!(tbl, tbl.clone());
    let parsed: AnswerTable =
        serde_json::from_str(&tbl.to_json().expect("seg json str")).expect("deser");
    assert_eq!(parsed, tbl);
    assert!(!tbl.is_materialized());

    // Already-sorted `sort_rows` stays unmaterialized.
    tbl.sort_rows();
    assert!(!tbl.is_materialized());

    // Truncating across chunk boundary stays unmaterialized and matches row table.
    let mut trunc = tbl.clone();
    trunc.truncate_rows(4);
    assert_eq!(trunc.len(), 4);
    assert!(!trunc.is_materialized());
    assert_eq!(trunc.iter().len(), 4);
    let mut expected_trunc = row_tbl.clone();
    expected_trunc.truncate_rows(4);
    assert_eq!(trunc, expected_trunc);
    assert_eq!(
        trunc.to_json_value().expect("trunc json"),
        expected_trunc.to_json_value().expect("exp trunc json")
    );
    trunc.truncate_rows(0);
    assert!(trunc.is_empty());
    assert!(trunc.row_at(0).is_none());

    // `push_row` appends without losing existing segmented rows.
    let mut pushed = tbl.clone();
    pushed.push_row(answer_row! { "node" => "r4", "vrf" => "default", "metric" => 99_u32 });
    assert_eq!(pushed.len(), 6);
    assert_eq!(
        pushed.row_at(5).and_then(|r| r.get("node").cloned()),
        Some(AnswerValue::from("r4"))
    );

    // Calling `.rows()` lazily materializes and matches bit-for-bit.
    assert_eq!(tbl.rows(), row_tbl.rows());
    assert!(tbl.is_materialized());
}

fn assert_row_representation_parity(mut row_a: AnswerRow, row_b: AnswerRow) {
    let e_row = answer_row! { "node" => "r1", "metric" => 5_u32, "active" => true };
    assert_eq!(row_a, e_row);
    assert_eq!(row_a.cmp(&e_row), Ordering::Equal);
    assert_eq!(row_a.cmp(&row_a), Ordering::Equal);
    assert_ne!(row_a, row_b);
    assert_eq!(row_a.len(), 3);
    assert!(!row_a.is_empty());
    assert_eq!(row_a.get("node").and_then(AnswerValue::as_str), Some("r1"));
    assert_eq!(row_a.get("missing"), None);

    let table =
        AnswerTable::new("test", node_metric_active_cols()).with_rows(vec![row_b, row_a.clone()]);
    assert_eq!(
        table.rows()[0].get("node").and_then(AnswerValue::as_str),
        Some("r1")
    );
    assert_eq!(
        table.rows()[1].get("node").and_then(AnswerValue::as_str),
        Some("r2")
    );
    let json = table.to_json().expect("serialize rows");
    let parsed: AnswerTable = serde_json::from_str(&json).expect("deserialize rows");
    assert_eq!(parsed, table);

    let mut extra_row = row_a.clone();
    row_a.insert("metric", 9_u32);
    assert_eq!(row_a.get("metric").and_then(AnswerValue::as_u64), Some(9));
    extra_row.insert("extra", "val");
    assert_eq!(extra_row.len(), 4);
    assert_eq!(
        extra_row.get("extra").and_then(AnswerValue::as_str),
        Some("val")
    );
}

#[test]
fn schema_and_flat_block_rows_match_entry_rows_across_eq_ord_serde_and_mutation() {
    let schema = RowSchema::from_sorted_static(&["active", "metric", "node"]);
    let s_row_a = AnswerRow::from_schema_values(
        Arc::clone(&schema),
        Box::new([
            AnswerValue::from(true),
            AnswerValue::from(5_u32),
            AnswerValue::from("r1"),
        ]),
    );
    let s_row_b = AnswerRow::from_schema_values(
        Arc::clone(&schema),
        Box::new([
            AnswerValue::from(false),
            AnswerValue::from(1_u32),
            AnswerValue::from("r2"),
        ]),
    );
    assert_row_representation_parity(s_row_a, s_row_b);

    let pool = vec![
        AnswerValue::from(true),
        AnswerValue::from(5_u32),
        AnswerValue::from("r1"),
        AnswerValue::from(false),
        AnswerValue::from(1_u32),
        AnswerValue::from("r2"),
    ];
    let block = FlatRowBlock::new(schema, pool, vec![0, 1, 2, 3, 4, 5]);
    assert_row_representation_parity(
        AnswerRow::from_flat(Arc::clone(&block), 0),
        AnswerRow::from_flat(block, 3),
    );
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn columnar_table_avoids_materializing_rows_until_slice_requested() {
    let schema = RowSchema::from_sorted_static(&["active", "metric", "node"]);
    let columnar = ColumnarTable::new(
        schema,
        2,
        Box::new([
            ColumnarColumn::from_u32(
                vec![AnswerValue::from(false), AnswerValue::from(true)],
                vec![0, 1],
            ),
            ColumnarColumn::from_u32(
                vec![AnswerValue::from(10_u32), AnswerValue::from(5_u32)],
                vec![0, 1],
            ),
            ColumnarColumn::from_u32(
                vec![AnswerValue::from("r2"), AnswerValue::from("r1")],
                vec![0, 1],
            ),
        ]),
    );

    let mut table = AnswerTable::from_columnar("test_col", node_metric_active_cols(), columnar);
    assert_eq!(table.len(), 2);
    assert!(!table.is_empty());
    assert!(!table.is_materialized());

    table.sort_rows();
    assert!(!table.is_materialized());
    assert_eq!(
        table.row_at(0).and_then(|r| r.get("node").cloned()),
        Some(AnswerValue::from("r1"))
    );
    assert_eq!(
        table.row_at(1).and_then(|r| r.get("node").cloned()),
        Some(AnswerValue::from("r2"))
    );
    assert!(table.row_at(2).is_none());

    let iter_nodes: Vec<String> = table
        .iter()
        .filter_map(|r| {
            r.get("node")
                .and_then(AnswerValue::as_str)
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(iter_nodes, vec!["r1", "r2"]);
    assert!(!table.is_materialized());

    let json = table.to_json().expect("serialize columnar table");
    assert!(!table.is_materialized());
    let parsed: AnswerTable = serde_json::from_str(&json).expect("deserialize columnar table");
    assert_eq!(parsed, table);
    assert!(!table.is_materialized());

    let mut truncated = table.clone();
    truncated.truncate_rows(1);
    assert_eq!(truncated.len(), 1);
    assert!(!truncated.is_materialized());
    assert_eq!(
        truncated.row_at(0).and_then(|r| r.get("node").cloned()),
        Some(AnswerValue::from("r1"))
    );

    assert_eq!(table.rows().len(), 2);
    assert!(table.is_materialized());
    assert_eq!(
        table.rows()[0].get("node").and_then(AnswerValue::as_str),
        Some("r1")
    );

    // ColumnIndices widening U8 -> U16 -> U32.
    let mut idx = ColumnIndices::with_capacity_for_pool(4, 2);
    for v in [0_u32, 255, 256, 70_000] {
        idx.push(v);
    }
    assert_eq!(idx.len(), 4);
    for (i, expected) in [0_usize, 255, 256, 70_000].into_iter().enumerate() {
        assert_eq!(idx.get(i), expected);
    }
}

#[test]
fn constant_and_rle_columns_match_row_table_bit_for_bit() {
    let schema = RowSchema::from_sorted_static(&["metric", "node", "tag", "vrf"]);
    let cols = answer_columns! { "node": Str, "vrf": Str, "metric": Int, "tag": Int };

    let columnar = ColumnarTable::new(
        Arc::clone(&schema),
        6,
        Box::new([
            ColumnarColumn::from_u32(
                vec![
                    AnswerValue::from(10_u32),
                    AnswerValue::from(20_u32),
                    AnswerValue::from(30_u32),
                ],
                vec![0, 1, 2, 0, 1, 2],
            ),
            ColumnarColumn::rle(
                vec![3, 4, 6],
                vec![
                    AnswerValue::from("r1"),
                    AnswerValue::from("r2"),
                    AnswerValue::from("r3"),
                ],
            ),
            ColumnarColumn::constant(AnswerValue::Null, 6),
            ColumnarColumn::constant(AnswerValue::from("default"), 6),
        ]),
    );
    let col_table = AnswerTable::from_columnar("routes", cols.clone(), columnar);
    let row_table = AnswerTable::new("routes", cols.clone()).with_rows(
        [
            ("r1", 10_u32),
            ("r1", 20),
            ("r1", 30),
            ("r2", 10),
            ("r3", 20),
            ("r3", 30),
        ]
        .into_iter()
        .map(|(n, m)| {
            answer_row! { "node" => n, "vrf" => "default", "metric" => m, "tag" => AnswerValue::Null }
        })
        .collect(),
    );

    assert_table_parity(&col_table, &row_table);
    assert!(!col_table.is_materialized());
    assert_eq!(col_table.rows(), row_table.rows());
    assert!(col_table.is_materialized());

    let unsorted = ColumnarTable::new(
        schema,
        4,
        Box::new([
            ColumnarColumn::from_u32(
                vec![AnswerValue::from(20_u32), AnswerValue::from(10_u32)],
                vec![0, 1, 0, 1],
            ),
            ColumnarColumn::rle(
                vec![2, 4],
                vec![AnswerValue::from("r2"), AnswerValue::from("r1")],
            ),
            ColumnarColumn::constant(AnswerValue::Null, 4),
            ColumnarColumn::constant(AnswerValue::from("default"), 4),
        ]),
    );
    let mut sorted_col = AnswerTable::from_columnar("routes", cols, unsorted);
    sorted_col.sort_rows();
    assert!(!sorted_col.is_materialized());
    let nodes: Vec<_> = sorted_col
        .rows()
        .iter()
        .map(|r| r.get("node").and_then(AnswerValue::as_str))
        .collect();
    let metrics: Vec<_> = sorted_col
        .rows()
        .iter()
        .map(|r| r.get("metric").and_then(AnswerValue::as_u64))
        .collect();
    assert_eq!(nodes, vec![Some("r1"), Some("r1"), Some("r2"), Some("r2")]);
    assert_eq!(metrics, vec![Some(10), Some(20), Some(10), Some(20)]);
}

#[test]
fn segmented_columnar_table_matches_row_table_across_all_operations() {
    let schema = RowSchema::from_sorted_static(&["metric", "node", "vrf"]);
    let cols = route_seg_cols();
    let (chunk_a, chunk_b, row_tbl) = route_seg_chunks(&schema);
    let empty_chunk = ColumnarTable::new(
        schema,
        0,
        Box::new([
            ColumnarColumn::constant(AnswerValue::Null, 0),
            ColumnarColumn::rle(Vec::new(), Vec::new()),
            ColumnarColumn::constant(AnswerValue::Null, 0),
        ]),
    );

    let empty_tbl =
        AnswerTable::from_columnar_chunks("routes", cols.clone(), vec![Arc::clone(&empty_chunk)]);
    assert!(empty_tbl.is_empty());
    assert_eq!(empty_tbl.len(), 0);

    let single_tbl = AnswerTable::from_columnar_chunks(
        "routes",
        cols.clone(),
        vec![Arc::clone(&empty_chunk), Arc::clone(&chunk_b)],
    );
    assert_eq!(single_tbl.len(), 2);
    assert!(!single_tbl.is_materialized());

    let seg_tbl = AnswerTable::from_columnar_chunks(
        "routes",
        cols.clone(),
        vec![Arc::clone(&chunk_a), empty_chunk, Arc::clone(&chunk_b)],
    );
    assert_segmented_ops(seg_tbl, &row_tbl);

    let mut unsorted_seg =
        AnswerTable::from_columnar_chunks("routes", cols, vec![chunk_b, chunk_a]);
    unsorted_seg.sort_rows();
    assert_eq!(unsorted_seg, row_tbl);
}

#[test]
fn lazy_segmented_columnar_table_matches_row_table_across_all_operations() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    #[derive(Debug)]
    struct CountingProvider {
        chunks: Vec<Arc<ColumnarTable>>,
        builds: AtomicUsize,
    }
    impl LazyTableSegmentProvider for CountingProvider {
        fn chunk_count(&self) -> usize {
            self.chunks.len()
        }
        fn build_chunk(&self, chunk_idx: usize) -> Arc<ColumnarTable> {
            self.builds.fetch_add(1, AtomicOrdering::Relaxed);
            Arc::clone(&self.chunks[chunk_idx])
        }
    }

    let schema = RowSchema::from_sorted_static(&["metric", "node", "vrf"]);
    let cols = route_seg_cols();
    let (chunk_a, chunk_b, row_tbl) = route_seg_chunks(&schema);
    let provider = Arc::new(CountingProvider {
        chunks: vec![Arc::clone(&chunk_a), Arc::clone(&chunk_b)],
        builds: AtomicUsize::new(0),
    });

    let empty_provider = Arc::clone(&provider);
    let empty_tbl = AnswerTable::new("routes", cols.clone()).with_lazy_segmented_columnar(
        empty_provider,
        Vec::new(),
        0,
    );
    assert!(empty_tbl.is_empty());
    assert_eq!(empty_tbl.len(), 0);
    assert_eq!(provider.builds.load(AtomicOrdering::Relaxed), 0);

    let lazy_provider = Arc::clone(&provider);
    let lazy_tbl = AnswerTable::new("routes", cols.clone()).with_lazy_segmented_columnar(
        lazy_provider,
        vec![3, 5],
        5,
    );
    assert_eq!(lazy_tbl.len(), 5);
    assert!(!lazy_tbl.is_empty());
    assert!(!lazy_tbl.is_materialized());
    assert_eq!(provider.builds.load(AtomicOrdering::Relaxed), 0);

    for i in 0..5 {
        assert_eq!(lazy_tbl.row_at(i), row_tbl.row_at(i));
    }
    assert!(lazy_tbl.row_at(5).is_none());
    assert_eq!(provider.builds.load(AtomicOrdering::Relaxed), 2);
    assert_segmented_ops(lazy_tbl, &row_tbl);

    let unsorted_provider = Arc::new(CountingProvider {
        chunks: vec![chunk_b, chunk_a],
        builds: AtomicUsize::new(0),
    });
    let mut unsorted_lazy = AnswerTable::new("routes", cols).with_lazy_segmented_columnar(
        unsorted_provider,
        vec![2, 5],
        5,
    );
    unsorted_lazy.sort_rows();
    assert_eq!(unsorted_lazy, row_tbl);
}

#[test]
fn columnar_slice_iter_iter_cow_and_filter_by_mask_stay_unmaterialized() {
    let schema = RowSchema::from_sorted_static(&["metric", "node", "vrf"]);
    let cols = route_seg_cols();
    let (chunk_a, _, _) = route_seg_chunks(&schema);

    let col_tbl = AnswerTable::from_columnar("routes", cols.clone(), Arc::clone(&chunk_a));
    assert!(!col_tbl.has_materialized_rows());
    assert_eq!(col_tbl.iter_cow().count(), 3);
    assert!(!col_tbl.has_materialized_rows());

    let page: Vec<AnswerRow> = col_tbl.slice_iter(1, 2).map(Cow::into_owned).collect();
    assert_eq!(page.len(), 2);
    assert_eq!(page[0], col_tbl.row_at(1).expect("row 1"));
    assert_eq!(page[1], col_tbl.row_at(2).expect("row 2"));
    assert_eq!(col_tbl.slice_iter(10, 5).count(), 0);
    assert_eq!(col_tbl.slice_iter(0, 0).count(), 0);
    assert!(!col_tbl.has_materialized_rows());

    let filtered_col = Arc::new(chunk_a.filter_by_mask(&[true, false, true]));
    let filtered_tbl = AnswerTable::from_columnar("routes", cols, filtered_col);
    assert!(!filtered_tbl.has_materialized_rows());
    assert_eq!(filtered_tbl.len(), 2);
    assert_eq!(filtered_tbl.row_at(0), col_tbl.row_at(0));
    assert_eq!(filtered_tbl.row_at(1), col_tbl.row_at(2));
}

#[test]
fn segmented_and_lazy_slice_iter_stay_unmaterialized() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    #[derive(Debug)]
    struct CountingProvider {
        chunks: Vec<Arc<ColumnarTable>>,
        builds: AtomicUsize,
    }
    impl LazyTableSegmentProvider for CountingProvider {
        fn chunk_count(&self) -> usize {
            self.chunks.len()
        }
        fn build_chunk(&self, chunk_idx: usize) -> Arc<ColumnarTable> {
            self.builds.fetch_add(1, AtomicOrdering::Relaxed);
            Arc::clone(&self.chunks[chunk_idx])
        }
    }

    let schema = RowSchema::from_sorted_static(&["metric", "node", "vrf"]);
    let cols = route_seg_cols();
    let (chunk_a, chunk_b, row_tbl) = route_seg_chunks(&schema);

    let seg_tbl = AnswerTable::from_columnar_chunks(
        "routes",
        cols.clone(),
        vec![Arc::clone(&chunk_a), Arc::clone(&chunk_b)],
    );
    let seg_page: Vec<AnswerRow> = seg_tbl.slice_iter(2, 2).map(Cow::into_owned).collect();
    assert_eq!(seg_page.len(), 2);
    assert_eq!(seg_page[0], row_tbl.row_at(2).expect("row 2"));
    assert_eq!(seg_page[1], row_tbl.row_at(3).expect("row 3"));
    assert!(!seg_tbl.has_materialized_rows());

    let provider = Arc::new(CountingProvider {
        chunks: vec![chunk_a, chunk_b],
        builds: AtomicUsize::new(0),
    });
    let lazy_provider = Arc::clone(&provider);
    let lazy_tbl =
        AnswerTable::new("routes", cols).with_lazy_segmented_columnar(lazy_provider, vec![3, 5], 5);
    let lazy_page: Vec<AnswerRow> = lazy_tbl.slice_iter(4, 1).map(Cow::into_owned).collect();
    assert_eq!(lazy_page.len(), 1);
    assert_eq!(lazy_page[0], row_tbl.row_at(4).expect("row 4"));
    assert_eq!(provider.builds.load(AtomicOrdering::Relaxed), 1);
    assert!(!lazy_tbl.has_materialized_rows());
}

#[test]
fn answer_row_macro_uses_schema_storage_and_static_pairs_borrow_keys() {
    let row_a = answer_row! { "node" => "r1", "metric" => 5_u32, "active" => true };
    let row_b = answer_row! { "node" => "r2", "metric" => 10_u32, "active" => false };
    assert!(row_a.is_schema_backed());
    assert!(row_b.is_schema_backed());
    assert_eq!(row_a.get("node").and_then(AnswerValue::as_str), Some("r1"));
    assert_eq!(row_a.get("metric").and_then(AnswerValue::as_u64), Some(5));
    assert_eq!(
        row_a.get("active").and_then(AnswerValue::as_bool),
        Some(true)
    );

    // Calling the same answer_row! site inside a loop shares the same Arc<RowSchema>.
    let loop_rows: Vec<AnswerRow> = (0..3_u32)
        .map(|i| answer_row! { "node" => format!("r{i}"), "metric" => i })
        .collect();
    let first_schema = loop_rows[0].shared_schema().expect("schema backed");
    for r in &loop_rows[1..] {
        assert!(Arc::ptr_eq(
            first_schema,
            r.shared_schema().expect("schema backed")
        ));
    }

    // Ad-hoc static pairs borrow keys with zero String allocations and handle duplicate keys.
    let static_row = AnswerRow::from_static_pairs([
        ("node", AnswerValue::from("r1")),
        ("active", AnswerValue::from(true)),
        ("metric", AnswerValue::from(1_u32)),
        ("metric", AnswerValue::from(5_u32)),
    ]);
    assert_eq!(static_row, row_a);
    assert!(static_row.has_only_borrowed_keys());

    let mut inserted = AnswerRow::new();
    inserted.insert_static("node", "r1");
    inserted.insert_static("metric", 5_u32);
    inserted.insert_static("active", true);
    assert_eq!(inserted, row_a);
    assert!(inserted.has_only_borrowed_keys());
}
