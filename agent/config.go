package main

import (
	"encoding/json"
	"log"
	"net/netip"
	"os"
	"path/filepath"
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
	var file struct {
		Lab  string `json:"lab_cidr"`
		IP   string `json:"server_ip"`
		Port int    `json:"port"`
	}
	exe, err := os.Executable()
	if err != nil {
		log.Fatal("Cannot locate the agent executable")
	}
	config, err := os.Open(filepath.Join(filepath.Dir(exe), "agent.json"))
	if err == nil {
		defer config.Close()
		decoder := json.NewDecoder(config)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&file) != nil {
			log.Fatal("Invalid agent.json. Use only lab_cidr, server_ip and port.")
		}
	} else if !os.IsNotExist(err) {
		log.Fatal("Cannot open agent.json")
	}
	if v := os.Getenv("LSA_LAB_CIDR"); v != "" {
		file.Lab = v
	}
	if v := os.Getenv("LSA_SERVER_IP"); v != "" {
		file.IP = v
	}
	lab, err := netip.ParsePrefix(file.Lab)
	if err != nil || !allowedSubnet(lab) {
		log.Fatal("LSA_LAB_CIDR must be a private or loopback IPv4 network")
	}
	ip, err := netip.ParseAddr(file.IP)
	if err != nil || !lab.Contains(ip) {
		log.Fatal("LSA_SERVER_IP must be an IPv4 address within LSA_LAB_CIDR")
	}
	port := os.Getenv("LSA_PORT")
	if port == "" && file.Port != 0 {
		port = strconv.Itoa(file.Port)
	}
	if port == "" {
		port = "8000"
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		log.Fatal("LSA_PORT must be between 1 and 65535")
	}
	serverURL = "http://" + ip.String() + ":" + strconv.FormatUint(n, 10)
	token = os.Getenv("LSA_TOKEN")
	reset := len(os.Args) == 2 && os.Args[1] == "--set-token"
	if token == "" || reset {
		token, err = agentToken(serverURL, reset)
		if err != nil {
			log.Fatal(err)
		}
	}
	if !validToken(token) {
		log.Fatal("LSA_TOKEN must contain visible ASCII characters without spaces")
	}
	return serverURL, token
}

func validToken(token string) bool {
	return token != "" && strings.IndexFunc(token, func(r rune) bool { return r < '!' || r > '~' }) < 0
}
