package com.nids.util;

public class NetworkUtils {

    private NetworkUtils() {}

    public static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.1f KB", bytes / 1024.0);
        if (bytes < 1024 * 1024 * 1024) return String.format("%.1f MB", bytes / (1024.0 * 1024));
        return String.format("%.1f GB", bytes / (1024.0 * 1024 * 1024));
    }

    public static boolean isPrivateIp(String ip) {
        if (ip == null) return false;
        return ip.startsWith("10.") ||
               ip.startsWith("192.168.") ||
               ip.matches("172\\.(1[6-9]|2\\d|3[01])\\..*") ||
               ip.equals("127.0.0.1");
    }

    public static String protocolName(int ipProto) {
        return switch (ipProto) {
            case 1 -> "ICMP";
            case 6 -> "TCP";
            case 17 -> "UDP";
            case 50 -> "ESP";
            case 51 -> "AH";
            case 58 -> "ICMPv6";
            default -> "Proto/" + ipProto;
        };
    }

    public static String formatMac(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return "??:??:??:??:??:??";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(":");
            sb.append(String.format("%02x", bytes[i]));
        }
        return sb.toString();
    }

    public static String formatIp(byte[] bytes) {
        if (bytes == null || bytes.length != 4) return "0.0.0.0";
        return (bytes[0] & 0xFF) + "." + (bytes[1] & 0xFF) + "." +
               (bytes[2] & 0xFF) + "." + (bytes[3] & 0xFF);
    }
}
