use crate::procs::list_by_user;

mod codesign;
mod config;
mod eventlog;
mod policy;
mod procs;

#[allow(dead_code)]

fn main() {
    let user = &std::env::var("USER").unwrap();
    println!("List for {user}");
    let list = list_by_user(user);
    for p in list {
        println!("{:>6} {}", p.pid, p.path);
    }
}
