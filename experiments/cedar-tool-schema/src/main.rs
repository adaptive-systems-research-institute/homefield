use std::error::Error;

use cedar_tool_schema::{TOOLS, generate};

fn main() -> Result<(), Box<dyn Error>> {
    println!("{}", serde_json::to_string_pretty(&generate(TOOLS)?)?);
    Ok(())
}
