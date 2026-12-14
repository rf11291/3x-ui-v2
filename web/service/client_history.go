package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func recordUsage(tx *gorm.DB, day string, rows []*xray.ClientTraffic, deltas map[string]*xray.ClientTraffic) error {
	batch := make([]model.ClientDay, 0, len(rows))
	for _, row := range rows {
		delta := deltas[row.Email]
		if delta == nil || delta.Up == 0 && delta.Down == 0 {
			continue
		}
		batch = append(batch, model.ClientDay{TrafficID: row.Id, Day: day, Up: delta.Up, Down: delta.Down})
	}
	if len(batch) == 0 {
		return nil
	}
	return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "traffic_id"}, {Name: "day"}}, DoUpdates: clause.Assignments(map[string]any{"up": gorm.Expr("up + excluded.up"), "down": gorm.Expr("down + excluded.down")})}).CreateInBatches(batch, 200).Error
}

func recordChange(tx *gorm.DB, id int, action string) error {
	return tx.Create(&model.ClientChange{TrafficID: id, At: time.Now().UnixMilli(), Action: action}).Error
}

func PruneClientHistory() {
	db := database.GetDB()
	cutoff := time.Now().AddDate(0, 0, -30)
	db.Where("day < ?", cutoff.Format("2006-01-02")).Delete(&model.ClientDay{})
	db.Where("at < ?", cutoff.UnixMilli()).Delete(&model.ClientChange{})
}

type ClientReport struct {
	Usage   []model.ClientDay    `json:"usage"`
	Changes []model.ClientChange `json:"changes"`
	Devices int64                `json:"devices"`
}

func subscriptionHash(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// Called after the subscription was resolved. A single SQLite statement
// serializes the count and insert, including simultaneous first use.
func AdmitDevice(id, hwid string, limit int) bool {
	if limit == 0 {
		return true
	}
	hwid = strings.TrimSpace(hwid)
	if id == "" || hwid == "" || len(hwid) > 256 || limit < 0 {
		return false
	}
	db := database.GetDB()
	sub := subscriptionHash(id)
	key := subscriptionHash(id + "\x00" + hwid)
	q := db.Exec(`INSERT OR IGNORE INTO subscription_devices(subscription,device)
 SELECT ?,? WHERE (SELECT COUNT(*) FROM subscription_devices WHERE subscription=?) < ?`, sub, key, sub, limit)
	if q.Error != nil {
		return false
	}
	if q.RowsAffected > 0 {
		return true
	}
	var n int64
	return db.Model(&model.SubscriptionDevice{}).Where("subscription=? AND device=?", sub, key).Count(&n).Error == nil && n == 1
}

func (s *InboundService) ClientHistory(owner, id int, email string, reset bool) (*ClientReport, error) {
	ib, err := s.GetInbound(id)
	if err != nil || ib.UserId != owner || email == "" {
		return nil, errors.New("unknown client")
	}
	db := database.GetDB()
	var row xray.ClientTraffic
	if err := db.Where("inbound_id=? AND email=?", id, email).First(&row).Error; err != nil {
		return nil, err
	}
	var report ClientReport
	if err := db.Where("traffic_id=? AND day>=?", row.Id, time.Now().AddDate(0, 0, -29).Format("2006-01-02")).Order("day").Find(&report.Usage).Error; err != nil {
		return nil, err
	}
	clients, err := s.GetClients(ib)
	if err != nil {
		return nil, err
	}
	for _, client := range clients {
		if client.Email != email || client.SubID == "" {
			continue
		}
		sub := subscriptionHash(client.SubID)
		if reset {
			err = db.Transaction(func(tx *gorm.DB) error {
				if err := tx.Where("subscription=?", sub).Delete(&model.SubscriptionDevice{}).Error; err != nil {
					return err
				}
				return recordChange(tx, row.Id, "devices-reset")
			})
			if err != nil {
				return nil, err
			}
		}
		if err := db.Model(&model.SubscriptionDevice{}).Where("subscription=?", sub).Count(&report.Devices).Error; err != nil {
			return nil, err
		}
		break
	}
	if err := db.Where("traffic_id=?", row.Id).Order("id desc").Limit(20).Find(&report.Changes).Error; err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	return &report, nil
}
