fn main() {
    println!("cargo:rustc-cdylib-link-arg=/DYNAMICBASE:NO");
    println!("cargo:rustc-cdylib-link-arg=/BASE:0x2F000000000");
}
