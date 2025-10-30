package main

import (
	"log"
	"net"
	"os"
	"os/signal"
	"time"

	"github.com/cilium/ebpf/link"
)

func main() {
	var objs netspeedObjects
	if err := loadNetspeedObjects(&objs, nil); err != nil {
		log.Fatal("Loading eBPF objs: ", err)
	}
	defer objs.Close()

	ifname := "enp2s0" // Change this to an interface on your machine.
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		log.Fatalf("Getting interface %s: %s", ifname, err)
	}

	// Attach count_packets to the network interface
	link, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.CountNetBytes,
		Interface: iface.Index,
	})
	if err != nil {
		log.Fatal("Attaching XDP:", err)
	}
	defer link.Close()

	log.Printf("Counting network bytes on %s..", ifname)

	var prevCnt uint64 = 0
	tick := time.Tick(time.Second)
	stop := make(chan os.Signal, 5)
	signal.Notify(stop, os.Interrupt)
	for {
		select {
		case <-tick:
			var count uint64
			err := objs.Netbytescnt.Lookup(uint32(0), &count)
			if err != nil {
				log.Fatal("Map lookup:", err)
			}
			log.Printf("Speed %f Mb/s", float64(count-prevCnt)/(1024*1024))
			prevCnt = count
		case <-stop:
			log.Print("Received signal, exiting..")
			return
		}
	}
}
