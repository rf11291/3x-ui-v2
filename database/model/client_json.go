package model

import (
	"encoding/json"
	"strconv"
)

// Older forms sent an unset Telegram ID as "" and numeric IDs as strings.
// Decode that field explicitly without losing the remainder of the client.
func (c *Client) UnmarshalJSON(b []byte) error {
	type plain Client
	var wire struct {
		*plain
		Telegram json.RawMessage `json:"tgId"`
	}
	wire.plain = (*plain)(c)
	if err := json.Unmarshal(b, &wire); err != nil {
		return err
	}
	if len(wire.Telegram) == 0 || string(wire.Telegram) == "null" || string(wire.Telegram) == `""` {
		c.TgID = 0
		return nil
	}
	if wire.Telegram[0] != '"' {
		return json.Unmarshal(wire.Telegram, &c.TgID)
	}
	var value string
	if err := json.Unmarshal(wire.Telegram, &value); err != nil {
		return err
	}
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return err
	}
	c.TgID = id
	return nil
}
