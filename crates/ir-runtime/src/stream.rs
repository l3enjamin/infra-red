//! Normalized stream-JSON event parser for headless coding agent output (`IR-203`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Normalized event emitted by headless agent CLI runs (`claude --output-format stream-json`,
/// `codex exec --json`, `agy --output-format stream-json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamEvent {
    Init {
        session_id: Option<String>,
        model: Option<String>,
    },
    TextDelta {
        text: String,
    },
    ToolUse {
        name: String,
        input: Value,
    },
    ToolResult {
        name: String,
        is_error: bool,
    },
    Result {
        is_error: bool,
        total_tokens: Option<u64>,
        cost_usd: Option<f64>,
    },
    Raw {
        value: Value,
    },
}

/// Parses a single NDJSON / stream-JSON line into zero or more normalized [`StreamEvent`]s.
///
/// Returns an empty `Vec` for blank lines.
pub fn parse_stream_json_line(line: &str) -> anyhow::Result<Vec<StreamEvent>> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value = serde_json::from_str(trimmed)?;
    Ok(normalize_value(val))
}

/// Parses multi-line NDJSON / stream-JSON output, skipping blank or non-JSON lines.
pub fn parse_stream_json(input: &str) -> Vec<StreamEvent> {
    input
        .lines()
        .filter_map(|line| parse_stream_json_line(line).ok())
        .flatten()
        .collect()
}

fn normalize_value(val: Value) -> Vec<StreamEvent> {
    let event_type = val.get("type").and_then(Value::as_str).unwrap_or("");
    match event_type {
        // Claude Code system init
        "system" if val.get("subtype").and_then(Value::as_str) == Some("init") => {
            vec![StreamEvent::Init {
                session_id: val
                    .get("session_id")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                model: val
                    .get("model")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
            }]
        }
        // Codex thread.started
        "thread.started" => vec![StreamEvent::Init {
            session_id: val
                .get("thread_id")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            model: None,
        }],
        // Anthropic/Claude streaming delta
        "content_block_delta" => {
            if let Some(text) = val
                .get("delta")
                .and_then(|d| d.get("text"))
                .and_then(Value::as_str)
            {
                return vec![StreamEvent::TextDelta {
                    text: text.to_string(),
                }];
            }
            vec![StreamEvent::Raw { value: val }]
        }
        // Claude assistant message envelope
        "assistant" => {
            let mut events = Vec::new();
            if let Some(content) = val
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(Value::as_array)
            {
                for item in content {
                    match item.get("type").and_then(Value::as_str) {
                        Some("text") => {
                            if let Some(text) = item.get("text").and_then(Value::as_str) {
                                events.push(StreamEvent::TextDelta {
                                    text: text.to_string(),
                                });
                            }
                        }
                        Some("tool_use") => {
                            if let Some(name) = item.get("name").and_then(Value::as_str) {
                                events.push(StreamEvent::ToolUse {
                                    name: name.to_string(),
                                    input: item.get("input").cloned().unwrap_or(Value::Null),
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            if events.is_empty() {
                events.push(StreamEvent::Raw { value: val });
            }
            events
        }
        // Codex item.completed
        "item.completed" => {
            if let Some(item) = val.get("item") {
                match item.get("type").and_then(Value::as_str) {
                    Some("agent_message") => {
                        if let Some(text) = item.get("text").and_then(Value::as_str) {
                            return vec![StreamEvent::TextDelta {
                                text: text.to_string(),
                            }];
                        }
                    }
                    Some("command_execution") => {
                        let name = item
                            .get("command")
                            .and_then(Value::as_str)
                            .unwrap_or("command")
                            .to_string();
                        let is_error = item
                            .get("exit_code")
                            .and_then(Value::as_i64)
                            .is_some_and(|code| code != 0);
                        return vec![StreamEvent::ToolResult { name, is_error }];
                    }
                    _ => {}
                }
            }
            vec![StreamEvent::Raw { value: val }]
        }
        // Claude result / Codex turn.completed | turn.failed | error
        "result" | "turn.completed" | "turn.failed" | "error" => {
            let is_error = matches!(event_type, "turn.failed" | "error")
                || val
                    .get("is_error")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let total_tokens = val.get("usage").and_then(|u| {
                let input = u.get("input_tokens").and_then(Value::as_u64);
                let output = u.get("output_tokens").and_then(Value::as_u64);
                (input.is_some() || output.is_some())
                    .then(|| input.unwrap_or(0).saturating_add(output.unwrap_or(0)))
            });
            let cost_usd = val.get("total_cost_usd").and_then(Value::as_f64);
            vec![StreamEvent::Result {
                is_error,
                total_tokens,
                cost_usd,
            }]
        }
        _ => vec![StreamEvent::Raw { value: val }],
    }
}
