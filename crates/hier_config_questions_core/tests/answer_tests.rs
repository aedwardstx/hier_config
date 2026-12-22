#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use hier_config_questions_core::answer::{
    AnswerColumn, AnswerColumnType, AnswerTable, AnswerValue,
};
use hier_config_questions_core::answer_row;

#[test]
fn answer_table_sorts_deterministically_by_schema_columns() {
    let cols = vec![
        AnswerColumn::new("node", AnswerColumnType::String).with_description("Device name"),
        AnswerColumn::new("metric", AnswerColumnType::Integer),
        AnswerColumn::new("active", AnswerColumnType::Boolean),
    ];
    let rows = [("r2", 10_u32, true), ("r1", 20, false), ("r1", 5, true)]
        .into_iter()
        .map(|(n, m, a)| answer_row! { "node" => n, "metric" => m, "active" => a })
        .collect();

    let table = AnswerTable::new("routes", cols).with_rows(rows);
    assert_eq!(table.question(), "routes");
    assert_eq!(table.columns().len(), 3);
    assert_eq!(table.len(), 3);
    assert!(!table.is_empty());

    let nodes: Vec<_> = table
        .rows()
        .iter()
        .map(|r| r.get("node").and_then(AnswerValue::as_str))
        .collect();
    let metrics: Vec<_> = table
        .rows()
        .iter()
        .map(|r| r.get("metric").and_then(AnswerValue::as_u64))
        .collect();
    assert_eq!(nodes, vec![Some("r1"), Some("r1"), Some("r2")]);
    assert_eq!(metrics, vec![Some(5), Some(20), Some(10)]);

    let json = table.to_json().expect("serialize");
    let parsed: AnswerTable = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(parsed, table);
    assert!(table.to_json_value().is_ok());
}

#[test]
fn answer_value_accessors_and_display() {
    assert!(AnswerValue::Null.is_null());
    assert_eq!(AnswerValue::Null.to_string(), "null");
    assert_eq!(AnswerValue::from(true).as_bool(), Some(true));
    assert_eq!(AnswerValue::from(true).to_string(), "true");
    assert_eq!(AnswerValue::from(42_u8).as_u64(), Some(42));
    assert_eq!(AnswerValue::from(42_u16).as_i64(), Some(42));
    assert_eq!(AnswerValue::from(-7_i64).as_i64(), Some(-7));
    assert_eq!(AnswerValue::from(-7_i64).as_u64(), None);
    assert_eq!(AnswerValue::from(-7_i64).to_string(), "-7");
    assert_eq!(AnswerValue::from("abc").as_str(), Some("abc"));

    let list = AnswerValue::from(vec![AnswerValue::from(1_u32), AnswerValue::from("two")]);
    assert_eq!(list.as_list().map(<[AnswerValue]>::len), Some(2));
    assert_eq!(list.to_string(), "[1, two]");

    let map = BTreeMap::from([
        ("a".to_string(), AnswerValue::from(1_u64)),
        ("b".to_string(), AnswerValue::from(false)),
    ]);
    let map_val = AnswerValue::from(map);
    assert_eq!(map_val.as_map().map(BTreeMap::len), Some(2));
    assert_eq!(map_val.to_string(), "{a: 1, b: false}");
}
