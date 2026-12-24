package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

const heartbeatInterval = 30 * time.Second

type report struct {
	Hostname string   `json:"hostname"`
	OS       string   `json:"os,omitempty"`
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
		// A malformed HTTP response can include reflected request data.
		if strings.Contains(err.Error(), token) {
			return errors.New("HTTP request failed")
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return responseError(resp.StatusCode)
	}
	return nil
}

const unauthorized = responseError(http.StatusUnauthorized)

// Only the main loop prompts. Each successful registration publishes a new
// session, so a late 401 from an old upload cannot invalidate its replacement.
type session struct {
	token    string
	rejected chan struct{}
}

type uploader struct {
	server string
	active atomic.Pointer[session]
}

func (u *uploader) send(path string, data any) error {
	s := u.active.Load()
	if s == nil {
		return errors.New("waiting for registration")
	}
	err := post(u.server+path, s.token, data)
	if err == unauthorized && u.active.CompareAndSwap(s, nil) {
		close(s.rejected)
	}
	return err
}

func (c *credential) register(server string, data report) error {
	if err := post(server+"/register", c.value, data); err != nil {
		return err
	}
	if c.entered {
		if err := saveToken(server, c.value); err != nil {
			log.Print("Cannot save the token with Windows DPAPI; using it for this run only.")
		} else {
			log.Print("Token saved with Windows DPAPI for this account and server.")
		}
		c.entered = false
	}
	return nil
}

func main() {
	server, cred := readConfig()
	if cred.value == "" {
		cred = enterCredential(server)
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		log.Fatal("could not read Windows hostname")
	}
	registration := report{Hostname: hostname, OS: windowsInfo()}
	heartbeat := report{Hostname: hostname}
	monitor := sampler{cpu: readCPU()}
	queue := subscribeEvents()
	uploads := &uploader{server: server}
	var sender sync.Once
	retry := 2 * time.Second
	for {
		err = cred.register(server, registration)
		if err == nil {
			log.Printf("registered %s with %s", hostname, server)
			s := &session{token: cred.value, rejected: make(chan struct{})}
			uploads.active.Store(s)
			sender.Do(func() {
				go sendEvents(uploads, hostname, queue)
				go sendAssessments(uploads, hostname)
			})
			retry = 2 * time.Second
			for err == nil {
				select {
				case <-s.rejected:
					err = unauthorized
					continue
				case <-time.After(heartbeatInterval):
				}
				heartbeat.Metrics = monitor.sample(len(queue))
				err = post(server+"/heartbeat", s.token, heartbeat)
				if err == nil {
					monitor.acknowledge(heartbeat.Metrics)
				}
			}
		}
		if err == unauthorized {
			uploads.active.Store(nil)
			log.Print("HTTP 401: token rejected. Check Dashboard > Settings > Authentication token.")
			cred = enterCredential(server)
			retry = 2 * time.Second
			continue
		}
		log.Printf("%v; retrying registration in %s", err, retry)
		time.Sleep(retry)
		retry = min(2*retry, 30*time.Second)
	}
}
