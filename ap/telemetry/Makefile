include $(TOPDIR)/rules.mk

PKG_NAME:=wavetail-telemetry
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-or-later
PKG_LICENSE_FILES:=../COPYING
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
WAVETAIL_CFLAGS:=-std=gnu17 -Wall -Wextra -Werror -pedantic -pedantic-errors -O3
WAVETAIL_CPPFLAGS:=$(patsubst -I%,-isystem %,$(TARGET_CPPFLAGS))

include $(INCLUDE_DIR)/package.mk

define Package/wavetail-telemetry
  SECTION:=net
  CATEGORY:=Network
  TITLE:=wavetail AP telemetry collector
  DEPENDS:=+libnl-core +libnl-genl +libubus +libubox +libopenssl
endef

define Package/wavetail-telemetry/description
  Read-only AP telemetry collector (libnl + hostapd ubus) pushing OTLP over mTLS.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(WAVETAIL_CFLAGS) $(WAVETAIL_CPPFLAGS) $(TARGET_LDFLAGS) -o $(PKG_BUILD_DIR)/wavetail-telemetry \
		$(PKG_BUILD_DIR)/node_exp.c \
		-lnl-3 -lnl-genl-3 -lubus -lubox -lssl -lcrypto
endef

define Package/wavetail-telemetry/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config $(1)/etc/wavetail
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/wavetail-telemetry $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/etc/init.d/wavetail-telemetry $(1)/etc/init.d/
	$(INSTALL_CONF) ./files/etc/config/wavetail-telemetry $(1)/etc/config/
	$(INSTALL_CONF) ./files/etc/wavetail/telemetry.conf $(1)/etc/wavetail/
endef

$(eval $(call BuildPackage,wavetail-telemetry))
