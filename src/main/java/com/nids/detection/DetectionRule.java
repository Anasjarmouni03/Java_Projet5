package com.nids.detection;

import com.nids.model.Alert;
import com.nids.model.PacketInfo;

public interface DetectionRule {

    Alert analyze(PacketInfo packet);

    String getName();

    boolean isEnabled();

    void setEnabled(boolean enabled);

    void reset();
}
