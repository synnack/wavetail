include $(TOPDIR)/rules.mk

PKG_NAME:=wifictl-agent
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-or-later
PKG_LICENSE_FILES:=../COPYING
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/wifictl-agent
  SECTION:=net
  CATEGORY:=Network
  TITLE:=wifictl AP control agent
  DEPENDS:=+libubus +libubox +libblobmsg-json +libopenssl +libjson-c
endef

define Package/wifictl-agent/description
OpenWrt AP control agent: hostapd 11k beacon-report policy and desired-state hooks.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -I$(PKG_BUILD_DIR) -o $(PKG_BUILD_DIR)/wifictl-agent \
		$(PKG_BUILD_DIR)/agent.c $(PKG_BUILD_DIR)/agent_bus.c $(PKG_BUILD_DIR)/lb_proxy_agent.c \
		$(PKG_BUILD_DIR)/lb_proxy_pkt.c $(PKG_BUILD_DIR)/arp_snoop_pkt.c \
		$(PKG_BUILD_DIR)/bfd_pkt.c \
		$(PKG_BUILD_DIR)/probe_pkt.c $(PKG_BUILD_DIR)/ops_probe.c \
		$(PKG_BUILD_DIR)/agent_bus.pb.c $(PKG_BUILD_DIR)/pb_common.c \
		$(PKG_BUILD_DIR)/pb_decode.c $(PKG_BUILD_DIR)/pb_encode.c \
		-lubus -lubox -lblobmsg_json -lssl -lcrypto -ljson-c
endef

define Package/wifictl-agent/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config $(1)/etc/wifictl
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/wifictl-agent $(1)/usr/sbin/
	$(INSTALL_BIN) ../../ap-info.sh $(1)/usr/sbin/wifictl-ap-info
	$(INSTALL_BIN) ./files/etc/init.d/wifictl-agent $(1)/etc/init.d/
	$(INSTALL_CONF) ./files/etc/config/wifictl-agent $(1)/etc/config/
	$(INSTALL_CONF) ./files/etc/wifictl/agent.conf $(1)/etc/wifictl/
endef

$(eval $(call BuildPackage,wifictl-agent))
