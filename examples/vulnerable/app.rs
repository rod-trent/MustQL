use std::env;
use std::process::Command;

fn search() {
    let args: Vec<String> = env::args().collect();
    let q = &args[1];
    Command::new("sh").arg(q);
}
