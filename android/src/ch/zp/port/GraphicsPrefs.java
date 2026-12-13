package ch.zp.port;

import java.util.Map;

/** Stored positions retain the indices of the corresponding native modes. */
final class GraphicsPrefs {
    static final int[] HEIGHTS = {360, 480, 540, 720, 900, 1080};
    static final int[] FPS = {24, 30, 40, 45, 60, 0};
    static final int[] WORKERS = {0, 2, 3, 4};
    static final String[] WORLDS = {"Original", "Mobile", "Performance", "Turbo"};
    static final String[] TEXTURES = {"Balanced", "High"};
    int height, fps, workers, present, world;
    boolean classic, high, characters, pinCores;

    static int index(int[] choices, int value) {
        for (int i = 0; i < choices.length; i++) if (choices[i] == value) return i;
        return -1;
    }

    static int[] legacyResolution(int index) {
        switch (index) {
            case 0: return new int[]{720, 0};
            case 2: return new int[]{900, 0};
            case 3: return new int[]{720, 1};
            default: return new int[]{540, 0};
        }
    }

    static boolean allowedFps(int cap) { return index(FPS, cap) >= 0; }

    static int recoveredMode(int world, int target) {
        if (world == 3 && (target == 4 || target == 2)) return target;
        return world;
    }

    private static int number(Map<String, ?> data, String key, int fallback) {
        Object value = data.get(key);
        return value instanceof Integer ? (int)value : fallback;
    }

    GraphicsPrefs(Map<String, ?> data) {
        int[] legacy = legacyResolution(number(data, "scale_idx_v2", 1));
        height = number(data, "height_v9", legacy[0]);
        if (index(HEIGHTS, height) < 0) height = 540;
        classic = data.containsKey("classic_v9") ? Boolean.TRUE.equals(data.get("classic_v9")) : legacy[1] == 1;
        fps = number(data, "fps_limit_v8", Boolean.FALSE.equals(data.get("cap_30")) ? 0 : 30);
        if (!allowedFps(fps)) fps = 30;
        workers = number(data, "workers_v9", 3);
        if (index(WORKERS, workers) < 0) workers = 3;
        world = number(data, "world_mode_v6", 3);
        if (world < 0 || world > 3) world = 3;
        high = Boolean.FALSE.equals(data.get("low_vram_v1"));
        characters = Boolean.TRUE.equals(data.get("turbo_characters"));
        present = number(data, "present_v9", data.containsKey("prefer_fifo_v1")
                ? (Boolean.TRUE.equals(data.get("prefer_fifo_v1")) ? 2 : 1) : 0);
        if (present < 0 || present > 2) present = 0;
        pinCores = !Boolean.FALSE.equals(data.get("pin_cores_v10"));
    }

    void preset(int index) {
        height = index == 0 ? 480 : (index == 1 || index == 2) ? 540 : 900;
        fps = index == 0 ? 24 : index == 2 ? 40 : 30;
        world = index == 0 ? 2 : (index == 1 || index == 2) ? 3 : 0;
        high = index == 3;
        workers = index == 0 ? 2 : 3;
        present = 0;
        characters = classic = false;
        pinCores = true;
    }

    int profile() {
        GraphicsPrefs sample = new GraphicsPrefs(java.util.Collections.emptyMap());
        for (int i = 0; i < 4; i++) {
            sample.preset(i);
            if (height == sample.height && fps == sample.fps && workers == sample.workers
                    && world == sample.world && high == sample.high && !classic && !characters
                    && present == 0 && pinCores)
                return i;
        }
        return 4;
    }

    int width(int displayWidth, int displayHeight) {
        double aspect = classic || displayHeight <= 0 ? 16.0 / 9.0
                : (double)Math.max(displayWidth, displayHeight) / Math.max(1, Math.min(displayWidth, displayHeight));
        return Math.max(64, ((int)Math.round(height * aspect) + 4) & ~7);
    }

    int mode() { return world == 3 && characters ? 4 : world; }
}
