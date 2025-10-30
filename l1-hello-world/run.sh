clang -O2 -target bpf -c hello.bpf.c -o hello.o
sudo bpftool prog load hello.o /sys/fs/bpf/mytracer autoattach
sudo bpftool prog tracelog