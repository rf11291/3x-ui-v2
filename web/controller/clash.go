package controller

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/util/common"
	"github.com/mhsanaei/3x-ui/v2/web/session"
)

// ClashRenderer is supplied by the subscription package at startup. The
// authenticated panel route also works when public subscriptions are off.
type ClashRenderer func(*model.Inbound, string, string, int) (string, error)

func (a *InboundController) singleClash(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	user := session.GetLoginUser(c)
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id < 1 || user == nil || a.renderClash == nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	ib, err := a.inboundService.GetInbound(id)
	if err != nil || ib.UserId != user.Id {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	index, err := strconv.Atoi(c.DefaultPostForm("endpoint", "0"))
	if err != nil || index < 0 {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	host, _ := common.RequestHost(c.Request)
	output, err := a.renderClash(ib, c.PostForm("email"), host, index)
	if err != nil {
		pureJsonMsg(c, http.StatusOK, false, I18nWeb(c, "clashUnsupported"))
		return
	}
	jsonObj(c, output, nil)
}
