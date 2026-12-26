include $(TOPDIR)/rules.mk

PKG_NAME:=wifictl-telemetry
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-or-later
PKG_LICENSE_FILES:=../COPYING
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

define Package/wifictl-telemetry
  SECTION:=net
  CATEGORY:=Network
  TITLE:=wifictl AP telemetry collector
  DEPENDS:=+libnl-core +libnl-genl +libubus +libubox +libopenssl
endef

define Package/wifictl-telemetry/description
  Read-only AP telemetry collector (libnl + hostapd ubus) pushing OTLP over mTLS.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -o $(PKG_BUILD_DIR)/wifictl-telemetry \
		$(PKG_BUILD_DIR)/node_exp.c \
		-lnl-3 -lnl-genl-3 -lubus -lubox -lssl -lcrypto
endef

define Package/wifictl-telemetry/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config $(1)/etc/wifictl
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/wifictl-telemetry $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/etc/init.d/wifictl-telemetry $(1)/etc/init.d/
	$(INSTALL_CONF) ./files/etc/config/wifictl-telemetry $(1)/etc/config/
	$(INSTALL_CONF) ./files/etc/wifictl/telemetry.conf $(1)/etc/wifictl/
endef

$(eval $(call BuildPackage,wifictl-telemetry))
