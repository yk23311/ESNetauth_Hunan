package com.esnetauth.hunan;

public final class NativeClient {
    private static final boolean LOADED;
    private static final String LOAD_ERROR;

    static {
        boolean loaded = false;
        String error = null;
        try {
            System.loadLibrary("netauth");
            loaded = true;
        } catch (UnsatisfiedLinkError | SecurityException e) {
            error = e.getMessage() != null ? e.getMessage() : e.toString();
        }
        LOADED = loaded;
        LOAD_ERROR = error;
    }

    private NativeClient() {
    }

    public static boolean isLoaded() {
        return LOADED;
    }

    public static String getLoadError() {
        return LOAD_ERROR;
    }

    /** 提供由 Java/Kotlin 侧采集的默认链路信息；缺失项可传空串或 0，供原生层记录具体缺失原因。 */
    public static native void setLinkInfo(String ipv4, String gateway, String mac, int ifindex, String ifname);

    /** 创建引擎；configPath、logDir 必须是绝对路径。失败返回 0。 */
    public static native long create(String configPath, String logDir, String probeUrl);

    public static native void destroy(long handle);

    public static native void connect(long handle);      // NA_COMMAND_CONNECT

    public static native void disconnect(long handle);   // NA_COMMAND_DISCONNECT（注销）

    public static native void reauth(long handle);       // NA_COMMAND_REAUTH（强制重认证）

    /** 推进引擎一次；由后台线程约每 1000 ms 调用。可能阻塞到网络超时（最长 op_timeout）。 */
    public static native void tick(long handle);

    /** 状态快照 JSON。 */
    public static native String statusJson(long handle);

    /** 最近 N 行日志（UTF-8，换行分隔）。 */
    public static native String logTail(long handle, int lines);

    /** 强制注销残留会话；返回结果 JSON：{"ok":true|false,"cleaned":true|false,"message":"..."} */
    public static native String forceLogout(long handle);
}
