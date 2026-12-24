package main

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func dpapi(data []byte, server string, decrypt bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty token data")
	}
	context := []byte("LSA Guard agent " + server)
	input := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	entropy := windows.DataBlob{Size: uint32(len(context)), Data: &context[0]}
	var result windows.DataBlob
	var err error
	if decrypt {
		err = windows.CryptUnprotectData(&input, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &result)
	} else {
		err = windows.CryptProtectData(&input, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &result)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(result.Data)))
	blob := unsafe.Slice(result.Data, result.Size)
	defer clear(blob)
	return append([]byte(nil), blob...), nil
}

func promptToken(server string) (string, error) {
	handle := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if windows.GetConsoleMode(handle, &mode) != nil ||
		windows.SetConsoleMode(handle, mode&^windows.ENABLE_ECHO_INPUT) != nil {
		return "", errors.New("run lsa-guard-agent.exe --set-token in a Windows console or update LSA_TOKEN")
	}
	defer windows.SetConsoleMode(handle, mode)
	fmt.Println("Server", server)
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Print("Dashboard token (hidden, without Bearer): ")
		input, err := reader.ReadString('\n')
		fmt.Println()
		if err != nil {
			return "", errors.New("token input cancelled")
		}
		if token := strings.TrimSpace(input); validToken(token) {
			return token, nil
		}
		fmt.Println("Enter only the token, using visible ASCII characters without spaces.")
	}
}

type credential struct {
	value   string
	entered bool // Only persist interactive input after successful registration.
}

func tokenFile() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "LSA Guard", "agent.dpapi"), nil
}

func loadCredential(server string, reset bool) credential {
	if reset {
		return credential{}
	}
	if token := os.Getenv("LSA_TOKEN"); token != "" {
		if !validToken(token) {
			log.Print("Invalid LSA_TOKEN format. Enter the raw token without Bearer.")
			return credential{}
		}
		log.Print("Using LSA_TOKEN (overrides the saved token).")
		return credential{value: token}
	}
	token, err := savedToken(server)
	if err == nil && validToken(token) {
		log.Print("Using the saved Windows DPAPI token.")
		return credential{value: token}
	}
	if !os.IsNotExist(err) {
		log.Print("Saved token unavailable for this address or Windows account.")
	}
	return credential{}
}

func savedToken(server string) (string, error) {
	file, err := tokenFile()
	if err != nil {
		return "", err
	}
	blob, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	plain, err := dpapi(blob, server, true)
	defer clear(plain)
	return string(plain), err
}

func enterCredential(server string) credential {
	if os.Getenv("LSA_TOKEN") != "" {
		log.Print("Update or remove LSA_TOKEN before the next launch; it overrides the saved token.")
	}
	token, err := promptToken(server)
	if err != nil {
		log.Fatal(err)
	}
	return credential{value: token, entered: true}
}

func saveToken(server, token string) error {
	file, err := tokenFile()
	if err != nil {
		return err
	}
	blob, err := dpapi([]byte(token), server, false)
	if err != nil {
		return errors.New("Windows could not protect the token")
	}
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), "agent-*.dpapi")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(blob)
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp.Name(), file)
}
