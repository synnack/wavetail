include $(TOPDIR)/rules.mk

PKG_NAME:=wavetail-agent
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-or-later
PKG_LICENSE_FILES:=../COPYING
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
WAVETAIL_CFLAGS:=-std=gnu17 -Wall -Wextra -Werror -pedantic -pedantic-errors -O3
WAVETAIL_CPPFLAGS:=$(patsubst -I%,-isystem %,$(TARGET_CPPFLAGS)) -isystem $(STAGING_DIR)/usr/include/libnl-tiny

include $(INCLUDE_DIR)/package.mk

define Package/wavetail-agent
  SECTION:=net
  CATEGORY:=Network
  TITLE:=wavetail AP control agent
  DEPENDS:=+libubus +libubox +libblobmsg-json +libopenssl +libjson-c +libnl-tiny
endef

define Package/wavetail-agent/description
OpenWrt AP control agent: hostapd 11k beacon-report policy and desired-state hooks.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(WAVETAIL_CFLAGS) $(WAVETAIL_CPPFLAGS) $(TARGET_LDFLAGS) -I$(PKG_BUILD_DIR) -o $(PKG_BUILD_DIR)/wavetail-agent \
		$(PKG_BUILD_DIR)/agent.c $(PKG_BUILD_DIR)/agent_bus.c $(PKG_BUILD_DIR)/lb_proxy_agent.c \
		$(PKG_BUILD_DIR)/lb_proxy_pkt.c $(PKG_BUILD_DIR)/arp_snoop_pkt.c \
		$(PKG_BUILD_DIR)/bfd_pkt.c \
		$(PKG_BUILD_DIR)/probe_pkt.c $(PKG_BUILD_DIR)/ops_probe.c \
		$(PKG_BUILD_DIR)/bearing_capture.c \
		$(PKG_BUILD_DIR)/sounding.c \
		$(PKG_BUILD_DIR)/agent_bus.pb.c $(PKG_BUILD_DIR)/pb_common.c \
		$(PKG_BUILD_DIR)/pb_decode.c $(PKG_BUILD_DIR)/pb_encode.c \
		-lubus -lubox -lblobmsg_json -lssl -lcrypto -ljson-c -lnl-tiny -lm
endef

define Package/wavetail-agent/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config $(1)/etc/wavetail
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/wavetail-agent $(1)/usr/sbin/
	$(INSTALL_BIN) ../../ap-info.sh $(1)/usr/sbin/wavetail-ap-info
	$(INSTALL_BIN) ./files/etc/init.d/wavetail-agent $(1)/etc/init.d/
	$(INSTALL_CONF) ./files/etc/config/wavetail-agent $(1)/etc/config/
	$(INSTALL_CONF) ./files/etc/wavetail/agent.conf $(1)/etc/wavetail/
endef

$(eval $(call BuildPackage,wavetail-agent))
