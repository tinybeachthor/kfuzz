fn main() {
    kfuzz::concolic::main(concolic_fixture::run)
}
