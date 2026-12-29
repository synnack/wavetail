//! Source-marker coverage for the mt7915e ACK-slot (MUAR) module parameter
//! used by wavetail-sta-sim. The kernel module itself is built from
//! `ap/mt76/999-wavetail-nokey.patch`; this test keeps the patch and the
//! userspace sysfs consumer in lockstep.

const MT76_PATCH: &str = include_str!("../../ap/mt76/999-wavetail-nokey.patch");
const STA_SIM_MAIN: &str = include_str!("../../ap/sta-sim/src/sta_sim_main.c");

#[test]
fn mt76_patch_exposes_sta_ack_slot_module_parameter() {
    assert!(
        MT76_PATCH.contains(
            "module_param_cb(sta_ack_slot, &wavetail_sta_ack_slot_ops, NULL, 0200);"
        ),
        "sta_ack_slot write-only module parameter missing"
    );
    assert!(
        MT76_PATCH.contains("static int wavetail_sta_ack_slot_set("),
        "sta_ack_slot setter missing"
    );
    assert!(
        MT76_PATCH.contains("static int wavetail_parse_uint(") &&
        MT76_PATCH.contains("wavetail_hexval(p[0])") &&
        MT76_PATCH.contains("*p != '\\0'"),
        "sta_ack_slot must parse and strictly validate `band slot mac`"
    );
    assert!(
        MT76_PATCH.contains("band >= 2 || slot >= 32"),
        "sta_ack_slot must bounds-check band and slot"
    );
    assert!(
        MT76_PATCH.contains("mt7915_wavetail_ack_register(phy);"),
        "phy must register with the sta_ack_slot band table at init"
    );
    assert!(
        MT76_PATCH.contains("static DEFINE_MUTEX(wavetail_ack_lock);"),
        "sta_ack_slot phy table must be mutex-protected"
    );
    assert!(
        MT76_PATCH.contains("mt7915_wavetail_ack_unregister(phy);") &&
        MT76_PATCH.contains("mt7915_wavetail_ack_unregister(&dev->phy);"),
        "phy entries must be cleared on unregister to avoid stale pointers"
    );
    assert!(
        MT76_PATCH.contains("if (!p[0] || !p[1])") &&
        MT76_PATCH.contains("is_zero_ether_addr(addr) || is_multicast_ether_addr(addr)"),
        "sta_ack_slot must strictly validate MAC framing and unicast addresses"
    );
}

#[test]
fn mt76_patch_programs_muar_slot_entries() {
    assert!(
        MT76_PATCH.contains("int mt7915_mcu_muar_set(struct mt7915_phy *phy, u8 index,"),
        "MUAR setter missing"
    );
    assert!(
        MT76_PATCH.contains("EXPORT_SYMBOL_GPL(mt7915_mcu_muar_set);"),
        "MUAR setter must be exported"
    );
    assert!(
        MT76_PATCH.contains("MCU_EXT_CMD(MUAR_UPDATE)"),
        "MUAR setter must send the MUAR_UPDATE command"
    );
    assert!(
        MT76_PATCH.contains("mt7915_mcu_muar_set(phy, slot * 2, addr, true)"),
        "sta_ack_slot must map a slot to its even MUAR index"
    );
    assert!(
        MT76_PATCH.contains("wavetail_muar_mode"),
        "wavetail MUAR mode knob missing"
    );
    assert!(
        !MT76_PATCH.contains("wifictl_"),
        "mt76 patch must use wavetail naming, not legacy wifictl_ symbols"
    );
}

#[test]
fn sta_sim_writes_the_matching_sysfs_parameter() {
    assert!(
        STA_SIM_MAIN.contains(
            "open(\"/sys/module/mt7915e/parameters/sta_ack_slot\","
        ),
        "sta-sim must write the mt7915e sta_ack_slot parameter"
    );
    assert!(
        STA_SIM_MAIN.contains(
            "snprintf(buf, sizeof(buf), \"%d %d %02x:%02x:%02x:%02x:%02x:%02x\\n\","
        ),
        "sta-sim must send `band slot mac` to sta_ack_slot"
    );
}
