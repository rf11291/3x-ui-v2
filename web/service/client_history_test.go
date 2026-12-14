package service

import (
	"github.com/mhsanaei/3x-ui/v2/database"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/xray"
	"path/filepath"
	"testing"
)

func TestClientAccountingAndDevices(t *testing.T) {
	t.Setenv("XUI_DB_FOLDER", t.TempDir())
	if err := database.InitDB(filepath.Join(t.TempDir(), "history.db")); err != nil {
		t.Fatal(err)
	}
	defer database.CloseDB()
	db := database.GetDB()
	ib := &model.Inbound{UserId: 7, Tag: "test", Enable: true, Protocol: model.VMESS, Settings: `{"clients":[{"email":"test","enable":true,"subId":"shared"}]}`}
	if err := db.Create(ib).Error; err != nil {
		t.Fatal(err)
	}
	var svc InboundService
	if err := svc.AddClientStat(db, ib.Id, &model.Client{Email: "test", Enable: true}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, _, err := svc.AddTraffic(nil, []*xray.ClientTraffic{{Email: "test", Up: 3, Down: 2}}); err != nil {
			t.Fatal(err)
		}
	}
	if AdmitDevice("shared", "", 1) || !AdmitDevice("shared", "one", 1) || !AdmitDevice("shared", "one", 1) || AdmitDevice("shared", "two", 1) {
		t.Fatal("device limit not enforced")
	}
	if _, err := svc.ClientHistory(8, ib.Id, "test", true); err == nil {
		t.Fatal("cross-owner reset allowed")
	}
	report, err := svc.ClientHistory(7, ib.Id, "test", false)
	if err != nil || report.Devices != 1 || len(report.Changes) != 1 || len(report.Usage) != 1 || report.Usage[0].Up != 6 || report.Usage[0].Down != 4 {
		t.Fatalf("wrong client history: %+v, %v", report, err)
	}
	if _, err := svc.ClientHistory(7, ib.Id, "test", true); err != nil || !AdmitDevice("shared", "two", 1) {
		t.Fatalf("device reset failed: %v", err)
	}
}
