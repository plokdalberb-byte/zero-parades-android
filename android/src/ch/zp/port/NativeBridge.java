package ch.zp.port;

import android.view.Surface;

public final class NativeBridge {
    private static volatile boolean loaded = false;

    static {
        try {
            System.loadLibrary("zpruntime");
            System.loadLibrary("zpdriver");
            loaded = true;
        } catch (UnsatisfiedLinkError e) {
            android.util.Log.e("ZeroParadesPort", "Failed to load libzpruntime.so", e);
        }
    }

    public static boolean isLoaded() {
        return loaded;
    }

    static native String nativeProbe();
    static native long nativeOpenDriver(String hooks,String dir,String library);
    static native String nativeActiveDriver();
    static native String nativePresentMode();
    public static native boolean nativeCheckWorldReady(String gameDir, String filesDir, String cacheDir, int mode);
    public static native String nativePrepareWorld(String gameDir, String filesDir, String cacheDir, int mode);
    public static native String nativeGetPrepareProgress();
    public static native String nativeClearWorldCache(String filesDir, String cacheDir);
    public static native long nativeWorldCacheBytes(String filesDir, String cacheDir);
    public static native void nativeTrimTextures(int level);
    public static native String nativeInit(
            String gameDir,
            String saveDir,
            String cacheDir,
            String aotBundlePath,
            int width,
            int height,
            boolean lowVram,
            int presentMode,
            int fpsLimit,
            int workers,
            boolean compact,
            boolean profile, int vtMode, int flags, long driver, String pipelineDir
    );

    public static native String nativeStartGame();

    public static native void nativeSetSurface(Surface surface, int width, int height);

    /** action: 0 = down, 1 = up, 2 = move; button: 0 = LMB, 1 = RMB */
    public static native void nativeTouchMouse(int action, int button, int x, int y);

    public static native void nativeMouseWheel(int delta, int x, int y);

    public static native void nativeKeyEvent(int vkCode, int down);

    /** Full XInput controller #0 snapshot (buttons bitmask, LT/RT 0..255, sticks -32768..32767). */
    public static native void nativeGamepadState(
            int buttons,
            int leftTrigger,
            int rightTrigger,
            int thumbLx,
            int thumbLy,
            int thumbRx,
            int thumbRy
    );

    public static native int nativePullAudioPcm(short[] dstPcm16);

    public static native String nativeGetStatus();

    public static native String nativeGetPerfStats();
}
