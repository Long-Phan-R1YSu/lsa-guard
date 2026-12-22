package main

import (
	"bufio"
	"errors"
	"fmt"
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

func promptToken() (string, error) {
	handle := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if windows.GetConsoleMode(handle, &mode) != nil ||
		windows.SetConsoleMode(handle, mode&^windows.ENABLE_ECHO_INPUT) != nil {
		return "", errors.New("start the agent in a Windows console to enter the token")
	}
	defer windows.SetConsoleMode(handle, mode)
	fmt.Print("Shared lab token (hidden): ")
	input, err := bufio.NewReader(os.Stdin).ReadString('\n')
	fmt.Println()
	token := strings.TrimRight(input, "\r\n")
	if err != nil || !validToken(token) {
		return "", errors.New("enter a nonempty ASCII token without spaces")
	}
	return token, nil
}

func agentToken(server string, reset bool) (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	file := filepath.Join(base, "LSA Guard", "agent.dpapi")
	if !reset {
		blob, err := os.ReadFile(file)
		if err == nil {
			plain, err := dpapi(blob, server, true)
			if err == nil {
				defer clear(plain)
				return string(plain), nil
			}
			fmt.Println("Saved token unavailable for this address or Windows account.")
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	fmt.Println("Server", server)
	token, err := promptToken()
	if err != nil {
		return "", err
	}
	blob, err := dpapi([]byte(token), server, false)
	if err != nil {
		return "", errors.New("Windows could not protect the token")
	}
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		return "", err
	}
	return token, os.WriteFile(file, blob, 0600)
}
