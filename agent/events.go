package main

import (
	"encoding/xml"
	"log"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const (
	queueSize  = 256
	batchSize  = 16
	flushAfter = 2 * time.Second
)

type event struct {
	queued    time.Time
	Timestamp time.Time         `json:"timestamp"`
	RecordID  uint64            `json:"record_id"`
	EventID   uint16            `json:"event_id"`
	Provider  string            `json:"provider"`
	Channel   string            `json:"channel"`
	Fields    map[string]string `json:"fields"`
}

// Only these metadata fields can enter the queue. Never send raw XML or command lines.
var eventFields = map[uint16][]string{
	4624: {"TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType", "AuthenticationPackageName", "WorkstationName", "IpAddress", "IpPort", "ProcessName"},
	4625: {"TargetUserName", "TargetDomainName", "LogonType", "AuthenticationPackageName", "WorkstationName", "IpAddress", "IpPort", "ProcessName", "Status", "SubStatus", "FailureReason"},
	4672: {"SubjectUserName", "SubjectDomainName", "SubjectLogonId", "PrivilegeList"},
	4688: {"SubjectUserName", "SubjectDomainName", "SubjectLogonId", "NewProcessId", "NewProcessName", "ProcessId", "ParentProcessName"},
	4776: {"TargetUserName", "Workstation", "PackageName", "Status"},
	5140: {"SubjectUserName", "SubjectDomainName", "SubjectLogonId", "IpAddress", "IpPort", "ShareName", "ShareLocalPath", "AccessMask"},
	5145: {"SubjectUserName", "SubjectDomainName", "SubjectLogonId", "IpAddress", "IpPort", "ShareName", "ShareLocalPath", "RelativeTargetName", "AccessMask"},
	1:    {"ProcessGuid", "ProcessId", "Image", "User", "IntegrityLevel", "ParentProcessGuid", "ParentProcessId", "ParentImage"},
	10:   {"SourceProcessGUID", "SourceProcessId", "SourceImage", "TargetProcessGUID", "TargetProcessId", "TargetImage", "GrantedAccess", "SourceUser", "TargetUser"},
	11:   {"ProcessGuid", "ProcessId", "Image", "TargetFilename", "User"},
	12:   {"Level"},
}

func parseEvent(raw string) (event, error) {
	var doc struct {
		System struct {
			Provider struct {
				Name string `xml:"Name,attr"`
			}
			TimeCreated struct {
				SystemTime time.Time `xml:"SystemTime,attr"`
			}
			Channel       string
			EventID       uint16
			EventRecordID uint64
		}
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"EventData>Data"`
	}
	if err := xml.NewDecoder(strings.NewReader(raw)).Decode(&doc); err != nil {
		return event{}, err
	}
	sys := doc.System
	fields := make(map[string]string)
	var command string
	for _, data := range doc.Data {
		if (sys.EventID == 1 || sys.EventID == 4688) && data.Name == "CommandLine" {
			command = data.Value
		}
		if slices.Contains(eventFields[sys.EventID], data.Name) {
			value := strings.TrimSpace(data.Value)
			if value != "" && value != "-" {
				if len(value) > 512 {
					value = strings.ToValidUTF8(value[:512], "")
				}
				fields[data.Name] = value
			}
		}
	}
	if command != "" {
		hiveMetadata(fields, command)
	}
	return event{
		Timestamp: sys.TimeCreated.SystemTime.UTC(), RecordID: sys.EventRecordID,
		EventID: sys.EventID, Provider: sys.Provider.Name, Channel: sys.Channel, Fields: fields,
	}, nil
}

// Retain only fixed labels from local process telemetry, never arguments or output paths.
func hiveMetadata(fields map[string]string, command string) {
	image := fields["Image"]
	if image == "" {
		image = fields["NewProcessName"]
	}
	if !strings.EqualFold(filepath.Base(image), "reg.exe") {
		return
	}
	args, err := windows.DecomposeCommandLine(command)
	if err != nil || len(args) < 4 {
		return
	}
	operation := strings.ToLower(args[1])
	if operation != "save" && operation != "export" {
		return
	}
	key := strings.SplitN(strings.ToUpper(args[2]), `\`, 3)
	if len(key) < 2 || (key[0] != "HKLM" && key[0] != "HKEY_LOCAL_MACHINE") {
		return
	}
	switch key[1] {
	case "SAM", "SYSTEM", "SECURITY":
		fields["HiveName"], fields["HiveOperation"] = key[1], operation
	}
}

func sendEvents(server, token, hostname string, queue <-chan event) {
	batch := struct {
		Hostname string  `json:"hostname"`
		Events   []event `json:"events"`
	}{hostname, make([]event, 0, batchSize)}
	var batches, uploaded, dropped uint64
	var lastUpload time.Time
	for {
		// Block while idle. Start the flush deadline only after the first event.
		batch.Events = append(batch.Events[:0], <-queue)
		timer := time.NewTimer(flushAfter)
	collect:
		for len(batch.Events) < batchSize {
			select {
			case ev := <-queue:
				batch.Events = append(batch.Events, ev)
			case <-timer.C:
				break collect
			}
		}
		timer.Stop()
		for retry := 2 * time.Second; ; retry = min(2*retry, 30*time.Second) {
			err := post(server+"/events", token, batch)
			if err == nil {
				recordDelivery(batch.Events)
				batches++
				uploaded += uint64(len(batch.Events))
				if time.Since(lastUpload) >= 15*time.Second || retry > 2*time.Second {
					log.Printf("event batch uploaded size=%d batches=%d uploaded=%d queued=%d", len(batch.Events), batches, uploaded, len(queue))
					lastUpload = time.Now()
				}
				break
			}
			switch err {
			case responseError(http.StatusBadRequest), responseError(http.StatusRequestEntityTooLarge), responseError(http.StatusUnprocessableEntity):
				dropped += uint64(len(batch.Events))
				drops.Add(uint64(len(batch.Events)))
				log.Printf("events dropped size=%d upload_drops=%d reason=%v", len(batch.Events), dropped, err)
			default:
				log.Printf("event upload failed (%v), retrying in %s", err, retry)
				time.Sleep(retry)
				continue
			}
			break
		}
		clear(batch.Events)
	}
}
