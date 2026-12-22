package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

const heartbeatInterval = 30 * time.Second

type report struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os,omitempty"`
	Metrics  *metrics `json:"metrics,omitempty"`
}

func windowsInfo() string {
	v := windows.RtlGetVersion()
	name := "Windows"
	if v.ProductType != 1 { // VER_NT_WORKSTATION
		name = "Windows Server"
	}
	return fmt.Sprintf("%s %d.%d (build %d, %s)", name, v.MajorVersion, v.MinorVersion, v.BuildNumber, runtime.GOARCH)
}

// Send the token only to the configured IP. Ignore proxy settings and redirects.
var client = &http.Client{
	Timeout:   5 * time.Second,
	Transport: &http.Transport{IdleConnTimeout: 5 * time.Second},
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type responseError int

func (status responseError) Error() string {
	return fmt.Sprintf("server returned HTTP %d", status)
}

func post(url, token string, data any) error {
	body, err := json.Marshal(data)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return responseError(resp.StatusCode)
	}
	return nil
}

func main() {
	server, token := readConfig()
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		log.Fatal("could not read Windows hostname")
	}
	registration := report{Hostname: hostname, OS: windowsInfo()}
	heartbeat := report{Hostname: hostname}
	monitor := sampler{cpu: readCPU()}
	queue := subscribeEvents()
	var sender sync.Once
	retry := 2 * time.Second
	for {
		err = post(server+"/register", token, registration)
		if err == nil {
			log.Printf("registered %s with %s", hostname, server)
			sender.Do(func() {
				go sendEvents(server, token, hostname, queue)
				go sendAssessments(server, token, hostname)
			})
			retry = 2 * time.Second
			for err == nil {
				time.Sleep(heartbeatInterval)
				heartbeat.Metrics = monitor.sample(len(queue))
				err = post(server+"/heartbeat", token, heartbeat)
				if err == nil {
					monitor.acknowledge(heartbeat.Metrics)
				}
			}
		}
		log.Printf("%v; retrying registration in %s", err, retry)
		time.Sleep(retry)
		retry = min(2*retry, 30*time.Second)
	}
}
