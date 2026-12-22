package main

import (
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type metrics struct {
	CPU       *float64 `json:"cpu_percent"`
	RAM       *uint64  `json:"ram_bytes"`
	Queue     int      `json:"queue_size"`
	Dropped   uint64   `json:"dropped_events"`
	NewDrops  uint64   `json:"dropped_interval"`
	Delivered uint64   `json:"delivered_events"`
	Latency   *float64 `json:"delivery_ms"`
	elapsed   time.Duration
}

type cpuReading struct {
	at    time.Time
	ticks uint64
}

func readCPU() cpuReading {
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(windows.CurrentProcess(), &created, &exited, &kernel, &user) != nil {
		return cpuReading{}
	}
	ticks := func(t windows.Filetime) uint64 {
		return uint64(t.HighDateTime)<<32 | uint64(t.LowDateTime)
	}
	return cpuReading{time.Now(), ticks(kernel) + ticks(user)}
}

var memoryInfo = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

func workingSet() *uint64 {
	// PROCESS_MEMORY_COUNTERS contains two DWORDs and eight SIZE_T fields.
	var info struct {
		size, faults     uint32
		peak, current    uintptr
		quotaAndPagefile [6]uintptr
	}
	info.size = uint32(unsafe.Sizeof(info))
	ok, _, _ := memoryInfo.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&info)), uintptr(info.size))
	if ok == 0 {
		return nil
	}
	value := uint64(info.current)
	return &value
}

var drops atomic.Uint64
var deliveries struct {
	sync.Mutex
	count   uint64
	elapsed time.Duration
}

func recordDelivery(batch []event) {
	now := time.Now()
	var elapsed time.Duration
	for _, ev := range batch {
		elapsed += now.Sub(ev.queued)
	}
	deliveries.Lock()
	deliveries.count += uint64(len(batch))
	deliveries.elapsed += elapsed
	deliveries.Unlock()
}

type sampler struct {
	cpu     cpuReading
	dropped uint64
}

func (s *sampler) sample(queue int) *metrics {
	m := &metrics{RAM: workingSet(), Queue: queue, Dropped: drops.Load()}
	m.NewDrops = m.Dropped - s.dropped
	now := readCPU()
	if !s.cpu.at.IsZero() && now.at.After(s.cpu.at) && now.ticks >= s.cpu.ticks {
		// Process times are in 100 ns units. Normalize to total logical CPU capacity.
		percent := float64(now.ticks-s.cpu.ticks) * 10000 / float64(now.at.Sub(s.cpu.at)) / float64(runtime.NumCPU())
		m.CPU = &percent
	}
	s.cpu = now
	deliveries.Lock()
	m.Delivered, m.elapsed = deliveries.count, deliveries.elapsed
	deliveries.Unlock()
	if m.Delivered > 0 {
		ms := float64(m.elapsed) / float64(time.Millisecond) / float64(m.Delivered)
		m.Latency = &ms
	}
	return m
}

// Only consume the acknowledged interval. Keep concurrent deliveries for the next one.
func (s *sampler) acknowledge(m *metrics) {
	s.dropped = m.Dropped
	deliveries.Lock()
	deliveries.count -= m.Delivered
	deliveries.elapsed -= m.elapsed
	deliveries.Unlock()
}
