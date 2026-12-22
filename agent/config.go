package main

import (
	"log"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func allowedSubnet(lab netip.Prefix) bool {
	if !lab.IsValid() || lab != lab.Masked() {
		return false
	}
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"} {
		block := netip.MustParsePrefix(cidr)
		if lab.Bits() >= block.Bits() && block.Contains(lab.Addr()) {
			return true
		}
	}
	return false
}

func readConfig() (serverURL, token string) {
	lab, err := netip.ParsePrefix(os.Getenv("LSA_LAB_CIDR"))
	if err != nil || !allowedSubnet(lab) {
		log.Fatal("LSA_LAB_CIDR must be a private or loopback IPv4 network")
	}
	ip, err := netip.ParseAddr(os.Getenv("LSA_SERVER_IP"))
	if err != nil || !lab.Contains(ip) {
		log.Fatal("LSA_SERVER_IP must be an IPv4 address within LSA_LAB_CIDR")
	}
	port := os.Getenv("LSA_PORT")
	if port == "" {
		port = "8000"
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		log.Fatal("LSA_PORT must be between 1 and 65535")
	}
	token = os.Getenv("LSA_TOKEN")
	if token == "" || strings.IndexFunc(token, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
		log.Fatal("LSA_TOKEN must contain visible ASCII characters without spaces")
	}
	return "http://" + ip.String() + ":" + port, token
}
