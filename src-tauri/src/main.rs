// Cegah jendela konsol tambahan di Windows (release build)
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    kotaromiyabi_lib::run()
}
