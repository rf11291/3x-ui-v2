package model

// Traffic IDs isolate history across renames and reuse of old email labels.
type ClientDay struct {
	TrafficID int    `gorm:"primaryKey;autoIncrement:false" json:"-"`
	Day       string `gorm:"primaryKey;index" json:"day"`
	Up        int64  `json:"up"`
	Down      int64  `json:"down"`
}

type ClientChange struct {
	ID        int    `json:"-"`
	TrafficID int    `gorm:"index" json:"-"`
	At        int64  `gorm:"index" json:"at"`
	Action    string `json:"action"`
}

type SubscriptionDevice struct {
	Subscription string `gorm:"primaryKey"`
	Device       string `gorm:"primaryKey"`
}
