// Licensed under the Apache-2.0 license

package client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// checkRespHdr checks that the response header has all expected values and did not indicate an error.
func checkRespHdr(hdr RespHdr, legacyErrors bool) error {
	if hdr.Magic != RespMagic {
		fmt.Println(hdr)
		return errors.New("invalid response magic value")
	}
	if hdr.Status != 0 {
		return normalizeStatus(uint32(hdr.Status), legacyErrors)
	}
	return nil
}

// execCommand executes the command. It returns the response header in the case of success, for internal use (i.e., GetProfile).
// cmd must be a struct of fixed-size values (or pointer to such), and rsp must be a pointer to such a struct.
func execCommand(t Transport, code CommandCode, profile Profile, legacyErrors bool, cmd any, rsp any) (*RespHdr, *bytes.Reader, error) {
	hdr := CommandHdr{
		magic:   CmdMagic,
		cmd:     code,
		profile: profile,
	}

	buf := &bytes.Buffer{}
	binary.Write(buf, binary.LittleEndian, hdr)
	binary.Write(buf, binary.LittleEndian, cmd)

	resp, err := t.SendCmd(buf.Bytes())
	if err != nil {
		return nil, nil, err
	}

	respHdr := RespHdr{}

	r := bytes.NewReader(resp)
	if err = binary.Read(r, binary.LittleEndian, &respHdr); err != nil {
		return nil, nil, err
	}
	if err = checkRespHdr(respHdr, legacyErrors); err != nil {
		return nil, nil, err
	}

	if err = binary.Read(r, binary.LittleEndian, rsp); err != nil {
		return nil, nil, err
	}

	return &respHdr, r, nil
}
