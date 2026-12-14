package middleware

import (
	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/web/entity"
	"net/http/httptest"
	"testing"
)

func TestAccessPolicy(t *testing.T) {
	blocks, err := entity.AdminNetworks("127.0.0.1, 192.0.2.0/24,2001:db8::/32")
	if err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	r.Use(PanelAccess(blocks))
	r.POST("/", func(c *gin.Context) { c.Status(204) })
	for _, tc := range []struct {
		ip, origin string
		want       int
	}{
		{"127.0.0.1:9000", "https://local.test", 204}, {"127.0.0.1:9000", "https://local.test:444", 403}, {"127.0.0.1:9000", "http://local.test", 403}, {"192.0.2.3:1234", "", 204}, {"198.51.100.1:1234", "", 404}, {"[2001:db8::2]:1234", "", 204},
	} {
		req := httptest.NewRequest("POST", "https://local.test/", nil)
		req.RemoteAddr = tc.ip
		req.Header.Set("Origin", tc.origin)
		req.Header.Set("X-Real-IP", "127.0.0.1")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%v: %d", tc, w.Code)
		}
	}
}
