package main

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wevtapi      = windows.NewLazySystemDLL("wevtapi.dll")
	evtSubscribe = wevtapi.NewProc("EvtSubscribe")
	evtQuery     = wevtapi.NewProc("EvtQuery")
	evtNext      = wevtapi.NewProc("EvtNext")
	evtRender    = wevtapi.NewProc("EvtRender")
	evtClose     = wevtapi.NewProc("EvtClose")
)

const (
	subscribeFuture = 1
	subscribeOldest = 2
	actionError     = 0
	actionDeliver   = 1
	renderEventXML  = 1
)

type subscription struct {
	channel  string
	provider string
	query    string
	flags    uintptr
}

func subscribeEvents() <-chan event {
	queue := make(chan event, queueSize)
	// Wininit normally runs before the console agent. Limit its replay to this boot.
	sources := []subscription{
		{"Security", "Microsoft-Windows-Security-Auditing", "*[System[EventID=4624 or EventID=4625 or EventID=4672 or EventID=4688 or EventID=4776 or EventID=5140 or EventID=5145]]", subscribeFuture},
		{sysmonChannel, "Microsoft-Windows-Sysmon", "*[System[EventID=1 or EventID=10 or EventID=11]]", subscribeFuture},
		{"System", "Microsoft-Windows-Wininit", wininitQuery(windows.DurationSinceBoot()), subscribeOldest},
	}
	for _, source := range sources {
		go source.watch(queue)
	}
	return queue
}

func wininitQuery(uptime time.Duration) string {
	return fmt.Sprintf("*[System[Provider[@Name='Microsoft-Windows-Wininit'] and EventID=12 and TimeCreated[timediff(@SystemTime) <= %d]]]", uptime.Milliseconds())
}

func (s subscription) watch(queue chan<- event) {
	channel, _ := windows.UTF16PtrFromString(s.channel)
	query, _ := windows.UTF16PtrFromString(s.query)
	failed := make(chan windows.Errno, 1)
	// Windows serializes delivery for a subscription. Allocate one callback
	// and scratch buffer per channel, including across resubscriptions.
	buffer := make([]uint16, 64*1024)
	var received, dropped uint64
	var lastDrop time.Time
	lastReceived := make(map[uint16]time.Time)
	callback := windows.NewCallback(func(action, _ uintptr, handle uintptr) uintptr {
		switch uint32(action) {
		case actionError:
			select {
			case failed <- windows.Errno(uint32(handle)):
			default:
			}
			return 0
		case actionDeliver:
			// This handle belongs to Windows and expires when the callback returns.
		default:
			return 0
		}
		received++
		ev, err := render(handle, buffer)
		if err == nil {
			err = s.enqueue(queue, ev)
		}
		if err != nil {
			dropped++
			drops.Add(1)
			if time.Since(lastDrop) >= 15*time.Second {
				log.Printf("event dropped channel=%s received=%d dropped=%d reason=%v", s.channel, received, dropped, err)
				lastDrop = time.Now()
			}
		} else if time.Since(lastReceived[ev.EventID]) >= 30*time.Second {
			log.Printf("event received channel=%s id=%d record=%d received=%d dropped=%d", s.channel, ev.EventID, ev.RecordID, received, dropped)
			lastReceived[ev.EventID] = time.Now()
		}
		return 0
	})

	retry := 5 * time.Second
	for {
		sub, _, err := evtSubscribe.Call(0, 0, uintptr(unsafe.Pointer(channel)),
			uintptr(unsafe.Pointer(query)), 0, 0, callback, s.flags)
		if sub != 0 {
			log.Printf("subscribed channel=%s", s.channel)
			retry = 5 * time.Second
			err = <-failed
			// Closing from inside the delivery callback can deadlock.
			evtClose.Call(sub)
		}
		log.Printf("subscription failed channel=%s error=%v retry=%s", s.channel, err, retry)
		time.Sleep(retry)
		retry = min(2*retry, time.Minute)
	}
}

func (s subscription) enqueue(queue chan<- event, ev event) error {
	// The server checks canonical source names and rejects a whole batch
	// for a single invalid record. Validate the envelope before queueing.
	if !strings.EqualFold(ev.Channel, s.channel) || !strings.EqualFold(ev.Provider, s.provider) {
		return errors.New("unexpected channel or provider")
	}
	if ev.Timestamp.IsZero() || ev.RecordID == 0 || ev.RecordID > 1<<63-1 || eventFields[ev.EventID] == nil {
		return errors.New("missing or invalid event metadata")
	}
	ev.Channel, ev.Provider = s.channel, s.provider
	ev.queued = time.Now()
	select {
	case queue <- ev:
		return nil
	default:
		return errors.New("event queue full")
	}
}

func render(handle uintptr, buffer []uint16) (event, error) {
	var used, properties uint32
	ok, _, err := evtRender.Call(0, handle, renderEventXML, uintptr(len(buffer)*2),
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&properties)))
	if ok == 0 {
		return event{}, fmt.Errorf("EvtRender failed (%w), required bytes=%d", err, used)
	}
	if used == 0 || used%2 != 0 || used/2 > uint32(len(buffer)) {
		return event{}, errors.New("invalid EvtRender output length")
	}
	ev, err := parseEvent(windows.UTF16ToString(buffer[:used/2]))
	if err != nil {
		// XML errors can contain event text. Keep that out of the console.
		return event{}, errors.New("invalid event XML")
	}
	return ev, nil
}
