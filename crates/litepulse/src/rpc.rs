use serde_json::{Value, json};

use crate::serve::{Request, Response};

pub fn reply(request: Request<'_>) -> serde_json::Result<Response> {
    if request.method != "POST" || request.target != "/" {
        return Ok(Response {
            status: "404 Not Found",
            body: Vec::new(),
            headers: Vec::new(),
        });
    }
    let message = match serde_json::from_slice::<Value>(request.body) {
        Err(_) => error(&Value::Null, -32700, "parse error".to_owned()),
        Ok(value) => match value.get("method").and_then(Value::as_str) {
            Some(method) if value.get("jsonrpc").and_then(Value::as_str) == Some("2.0") => {
                let id = value.get("id").unwrap_or(&Value::Null);
                error(
                    id,
                    -32601,
                    format!("the method {method} does not exist/is not available"),
                )
            }
            _ => error(&Value::Null, -32600, "invalid request".to_owned()),
        },
    };
    Ok(Response::json(serde_json::to_vec(&message)?))
}

fn error(id: &Value, code: i32, message: String) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}
