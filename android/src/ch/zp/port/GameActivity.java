package ch.zp.port;

import android.app.Activity;
import android.graphics.Color;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.TextView;

public class GameActivity extends Activity implements SurfaceHolder.Callback {
    // Check a tiny sample of our own render surface after input. Do not retain frames.
    // Avoid changing any render targets mid-frame. Recover on the next launch.
    private SurfaceView gameSurface;
    private int turboMode, badFrames, cleanProbes;
    private boolean sampling, touching, worldVerified;
    private long lastMove;
    @Override public boolean dispatchTouchEvent(MotionEvent event) {
        int action = event.getActionMasked();
        if (action == MotionEvent.ACTION_DOWN) touching = true;
        if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) touching = false;
        if (action == MotionEvent.ACTION_MOVE || action == MotionEvent.ACTION_UP)
            lastMove = android.os.SystemClock.uptimeMillis();
        return super.dispatchTouchEvent(event);
    }
    private void checkWorld() {
        // A GPU readback stalls SurfaceFlinger/Mali even at 32 x 18. Verify only while
        // genuinely idle (>= 3s after input) and stop permanently once 2 clean probes pass.
        long quiet = android.os.SystemClock.uptimeMillis() - lastMove;
        if (worldVerified || turboMode < 3 || sampling || !hasWindowFocus() || lastMove == 0
                || touching || quiet < 3000 || quiet > 8500) {
            badFrames = 0;
            return;
        }
        if (!gameSurface.getHolder().getSurface().isValid()) return;
        final android.graphics.Bitmap b = android.graphics.Bitmap.createBitmap(
                32, 18, android.graphics.Bitmap.Config.ARGB_8888);
        sampling = true;
        final long epoch = lastMove;
        try {
            android.view.PixelCopy.request(gameSurface, b, status -> {
                int black = 0, pink = 0;
                if (status == android.view.PixelCopy.SUCCESS) {
                    for (int y=0;y<18;y++) for (int x=0;x<32;x++) {
                        int c = b.getPixel(x,y);
                        if ((c & 0x00fcfcfc) == 0) black++;
                        if (Color.red(c)>240 && Color.blue(c)>240 && Color.green(c)<16) pink++;
                    }
                }
                b.recycle();
                sampling = false;
                if (touching || lastMove != epoch) { badFrames = 0; return; }
                badFrames = (black >= 573 || pink > 144) ? badFrames+1 : 0;
                if (badFrames == 0) {
                    lastMove = 0;
                    if (++cleanProbes >= 2) worldVerified = true;
                }
                if (badFrames >= 4) {
                    int fallback = turboMode == 3 ? 4 : 2;
                    try {
                        java.nio.file.Files.write(new java.io.File(getFilesDir(),"world-recovery").toPath(),
                                new byte[]{(byte)fallback});
                        android.widget.Toast.makeText(this, "Graphics fallback on next launch",
                                android.widget.Toast.LENGTH_LONG).show();
                        turboMode = 0;
                    } catch (java.io.IOException ignored) {}
                }
            },uiHandler);
        } catch (IllegalArgumentException e) { sampling = false; b.recycle(); }
    }

    private TextView hudView;
    private RpgTouchOverlay overlay;
    private int renderWidth = 1280;
    private int renderHeight = 720;
    private volatile boolean audioRunning = false;
    private Thread audioThread;
    private static volatile boolean runtimeStarted = false;
    private static volatile boolean preparing;
    private boolean hudVisible = true;
    private String reportedMode = "";
    private void startupFailure(String message) {
        DriverStore.startupError(this,message);
        runOnUiThread(() -> {
            hudView.setVisibility(View.VISIBLE);
            hudView.setText(message);
            uiHandler.removeCallbacks(hudTick);
            uiHandler.postDelayed(() -> {
                finish();
                // This activity runs in :game. A failed Vulkan loader cannot be reused.
                android.os.Process.killProcess(android.os.Process.myPid());
            }, 2500);
        });
    }
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    @Override public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (runtimeStarted && level >= TRIM_MEMORY_RUNNING_MODERATE) NativeBridge.nativeTrimTextures(level);
    }

    private final Runnable hudTick = new Runnable() {
        @Override
        public void run() {
            if (!preparing) {
                checkWorld();
                String mode = NativeBridge.nativePresentMode();
                if (!mode.isEmpty() && !mode.equals(reportedMode)) {
                    reportedMode = mode;
                    new Thread(() -> DriverStore.markPresented(GameActivity.this,mode),"zp-driver-status").start();
                }
            }
            if (!preparing && hudView != null && hudVisible && NativeBridge.isLoaded()) {
                hudView.setText(NativeBridge.nativeGetPerfStats());
            }
            uiHandler.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (Build.VERSION.SDK_INT >= 28) {
            WindowManager.LayoutParams lp = getWindow().getAttributes();
            lp.layoutInDisplayCutoutMode =
                    WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
            getWindow().setAttributes(lp);
        }
        hideSystemUi();

        String gameDir = getIntent().getStringExtra("game_dir");
        String saveDir = getIntent().getStringExtra("save_dir");
        String cacheDir = getIntent().getStringExtra("cache_dir");
        String aotPath = getIntent().getStringExtra("aot_path");

        android.util.DisplayMetrics dm = new android.util.DisplayMetrics();
        getWindowManager().getDefaultDisplay().getRealMetrics(dm);
        int dispW = Math.max(dm.widthPixels, dm.heightPixels);
        int dispH = Math.min(dm.widthPixels, dm.heightPixels);
        double dispAspect = (dispH > 0) ? ((double) dispW / (double) dispH) : (16.0 / 9.0);
        int defaultUwW = Math.max(64, ((int) Math.round(720.0 * dispAspect) + 4) & ~7);

        renderWidth = getIntent().getIntExtra("width", defaultUwW);
        renderHeight = getIntent().getIntExtra("height", 720);
        final boolean lowVram = getIntent().getBooleanExtra("low_vram", true);
        final boolean preferFifo = getIntent().getBooleanExtra("prefer_fifo", false);

        FrameLayout frame = new FrameLayout(this);
        frame.setBackgroundColor(Color.BLACK);

        SurfaceView surfaceView = gameSurface = new SurfaceView(this);
        // Lock SurfaceView buffer to renderWidth x renderHeight so Mali renders at crisp target
        // resolution (scaled by hardware display compositor) and touch coords match 1:1!
        surfaceView.getHolder().setFixedSize(renderWidth, renderHeight);
        surfaceView.getHolder().addCallback(this);
        surfaceView.setOnTouchListener((v, ev) -> {
            int x = (int) (ev.getX() * renderWidth / Math.max(1, v.getWidth()));
            int y = (int) (ev.getY() * renderHeight / Math.max(1, v.getHeight()));
            int btn = (overlay != null && overlay.isRmbMode()) ? 1 : 0;
            switch (ev.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    NativeBridge.nativeTouchMouse(0, btn, x, y);
                    break;
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    NativeBridge.nativeTouchMouse(1, btn, x, y);
                    break;
                case MotionEvent.ACTION_MOVE:
                    NativeBridge.nativeTouchMouse(2, btn, x, y);
                    break;
            }
            return true;
        });
        // Fill 100% edge-to-edge (ZERO black sidebars) when render aspect matches the Ultrawide display;
        // preserve centered aspect-fit only when the user explicitly selects a classic 16:9 mode.
        double renderAspect = (double) renderWidth / Math.max(1, renderHeight);
        FrameLayout.LayoutParams surfLp;
        if (Math.abs(renderAspect - dispAspect) < 0.04) {
            surfLp = new FrameLayout.LayoutParams(
                    FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT);
        } else {
            int surfW = dispW;
            int surfH = (int) ((long) surfW * renderHeight / Math.max(1, renderWidth));
            if (surfH > dispH) {
                surfH = dispH;
                surfW = (int) ((long) surfH * renderWidth / Math.max(1, renderHeight));
            }
            surfLp = new FrameLayout.LayoutParams(surfW, surfH);
            surfLp.gravity = Gravity.CENTER;
        }
        frame.addView(surfaceView, surfLp);

        hudView = new TextView(this);
        hudView.setTextColor(Color.parseColor("#E6F0FF"));
        hudView.setBackgroundColor(Color.parseColor("#66000000"));
        hudView.setPadding(12, 6, 12, 6);
        hudView.setTextSize(10f);
        hudView.setText("Starting ZERO PARADES...");
        FrameLayout.LayoutParams hudLp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT);
        hudLp.gravity = Gravity.TOP | Gravity.START;
        hudLp.leftMargin = Math.max(36, (int) (dispW * 0.018));
        hudLp.topMargin = 8;
        frame.addView(hudView, hudLp);

        overlay = new RpgTouchOverlay(this);
        overlay.setOnSettingsClickListener(() -> {
            hudVisible = !hudVisible;
            hudView.setVisibility(hudVisible ? View.VISIBLE : View.GONE);
        });
        frame.addView(overlay, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT));

        setContentView(frame);
        uiHandler.postDelayed(hudTick, 1000);

        if (!runtimeStarted) {
            preparing = true;
            runtimeStarted = true;
            new Thread(() -> {
                try {
                    android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_DISPLAY);
                } catch (Throwable ignored) {
                }
                try (java.io.InputStream in = getAssets().open("tiles.routes")) {
                    java.nio.file.Files.copy(in, new java.io.File(getCacheDir(),"tiles.routes").toPath(),
                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                } catch (java.io.IOException ignored) {}
                int mode = getIntent().getIntExtra("world_mode", 0);
                java.io.File extFiles = getExternalFilesDir(null);
                if (mode >= 1 && mode <= 4 && extFiles != null && gameDir != null && cacheDir != null && NativeBridge.isLoaded()) {
                    String extPath = extFiles.getAbsolutePath();
                    if (!NativeBridge.nativeCheckWorldReady(gameDir, extPath, cacheDir, mode)) {
                        final boolean[] polling = {true};
                        final Runnable pollHud = new Runnable() {
                            @Override public void run() {
                                if (!polling[0]) return;
                                String raw = NativeBridge.nativeGetPrepareProgress();
                                int sep = raw.indexOf('|');
                                String txt = sep > 0 ? raw.substring(sep + 1) + " (" + raw.substring(0, sep) + "%)" : raw;
                                if (!txt.isEmpty()) hudView.setText("Optimizing: " + txt);
                                uiHandler.postDelayed(this, 250);
                            }
                        };
                        uiHandler.post(pollHud);
                        String err;
                        try {
                            err = NativeBridge.nativePrepareWorld(gameDir, extPath, cacheDir, mode);
                        } finally {
                            polling[0] = false;
                            uiHandler.removeCallbacks(pollHud);
                        }
                        if (err != null && !err.isEmpty()) {
                            android.util.Log.w("ZeroParades", "World prepare fallback: " + err);
                            if (mode >= 3) {
                                mode = 2;
                                if (!NativeBridge.nativeCheckWorldReady(gameDir, extPath, cacheDir, 2)) {
                                    String err2 = NativeBridge.nativePrepareWorld(gameDir, extPath, cacheDir, 2);
                                    if (err2 != null && !err2.isEmpty()) mode = 0;
                                }
                            } else {
                                mode = 0;
                            }
                            String msg = err;
                            runOnUiThread(() -> android.widget.Toast.makeText(this,
                                    "World fallback · " + msg, android.widget.Toast.LENGTH_LONG).show());
                        }
                    }
                } else if (mode < 0 || mode > 4) mode = 0;
                turboMode = mode;
                try {
                long handle = DriverStore.open(this);
                String res = NativeBridge.nativeInit(
                        gameDir != null ? gameDir : "",
                        saveDir != null ? saveDir : "",
                        cacheDir != null ? cacheDir : "",
                        aotPath != null ? aotPath : "",
                        renderWidth,
                        renderHeight,
                        lowVram,
                        getIntent().getIntExtra("present_mode", preferFifo ? 2 : 0),
                        getIntent().getIntExtra("fps_limit", 30),
                        getIntent().getIntExtra("workers", 3),
                        getIntent().getBooleanExtra("compact", true),
                        getIntent().getBooleanExtra("profile", false),
                        getIntent().getIntExtra("vt_mode", 2), (getIntent().getIntExtra("stream_flags", 9 | 2) & 255) | (mode << 8),
                        handle, DriverStore.pipelineDir(this)
                );
                if (res.startsWith("ERROR:")) { startupFailure(res); return; }
                preparing = false;
                runOnUiThread(() -> hudView.setText(res));
                startAudioPump();
                String runRes = NativeBridge.nativeStartGame();
                if (runRes.startsWith("ERROR:")) startupFailure(runRes);
                else runOnUiThread(() -> hudView.setText(runRes));
                } catch (Exception | LinkageError e) {
                    startupFailure(e.toString());
                }
            }, "zp-guest-main").start();
        } else {
            hudView.setText(NativeBridge.nativeGetPerfStats());
            startAudioPump();
        }
    }

    private void hideSystemUi() {
        getWindow().getDecorView().setSystemUiVisibility(
                View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                        | View.SYSTEM_UI_FLAG_FULLSCREEN
                        | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                        | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                        | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                        | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN);
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            hideSystemUi();
        }
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        if (overlay != null && overlay.onHardwareKey(keyCode, true)) {
            return true;
        }
        if (keyCode == KeyEvent.KEYCODE_BACK) {
            NativeBridge.nativeKeyEvent(0x1B, 1); // ESC down
            return true;
        }
        return super.onKeyDown(keyCode, event);
    }

    @Override
    public boolean onKeyUp(int keyCode, KeyEvent event) {
        if (overlay != null && overlay.onHardwareKey(keyCode, false)) {
            return true;
        }
        if (keyCode == KeyEvent.KEYCODE_BACK) {
            NativeBridge.nativeKeyEvent(0x1B, 0); // ESC up
            return true;
        }
        return super.onKeyUp(keyCode, event);
    }

    @Override
    public boolean onGenericMotionEvent(MotionEvent event) {
        if (overlay != null && overlay.onHardwareMotion(event)) {
            return true;
        }
        return super.onGenericMotionEvent(event);
    }

    private void startAudioPump() {
        if (audioRunning || !NativeBridge.isLoaded()) return;
        audioRunning = true;
        audioThread = new Thread(() -> {
            int minBuf = AudioTrack.getMinBufferSize(
                    48000, AudioFormat.CHANNEL_OUT_STEREO, AudioFormat.ENCODING_PCM_16BIT);
            AudioTrack track = new AudioTrack.Builder()
                    .setAudioAttributes(new AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_GAME)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                            .build())
                    .setAudioFormat(new AudioFormat.Builder()
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                            .setSampleRate(48000)
                            .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO)
                            .build())
                    .setBufferSizeInBytes(Math.max(minBuf, 7680))
                    .setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .build();
            short[] pcm = new short[960]; // 10ms stereo @ 48kHz
            track.play();
            while (audioRunning) {
                int pulled = NativeBridge.nativePullAudioPcm(pcm);
                if (pulled > 0) {
                    track.write(pcm, 0, pulled);
                } else {
                    try { Thread.sleep(2); } catch (InterruptedException ignored) { break; }
                }
            }
            track.stop();
            track.release();
        }, "zp-audio");
        audioThread.start();
    }

    @Override
    protected void onDestroy() {
        audioRunning = false;
        uiHandler.removeCallbacks(hudTick);
        super.onDestroy();
    }

    private void applySurfaceFrameRate(android.view.Surface surface) {
        if (surface == null || !surface.isValid()) return;
        int limit = getIntent().getIntExtra("fps_limit", 30);
        boolean capped = getIntent().getBooleanExtra("cap_30", limit > 0) && limit > 0;
        try {
            if (capped) {
                surface.setFrameRate((float) limit,
                        android.view.Surface.FRAME_RATE_COMPATIBILITY_FIXED_SOURCE,
                        android.view.Surface.CHANGE_FRAME_RATE_ONLY_IF_SEAMLESS);
            } else {
                surface.setFrameRate(0f,
                        android.view.Surface.FRAME_RATE_COMPATIBILITY_DEFAULT,
                        android.view.Surface.CHANGE_FRAME_RATE_ONLY_IF_SEAMLESS);
            }
        } catch (IllegalStateException | IllegalArgumentException ignored) { /* Native pacing remains active. */ }
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
        applySurfaceFrameRate(holder.getSurface());
        NativeBridge.nativeSetSurface(holder.getSurface(), renderWidth, renderHeight);
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        applySurfaceFrameRate(holder.getSurface());
        // Always report fixed renderWidth x renderHeight so Unity swapchain & Win32 coordinates match 1:1!
        NativeBridge.nativeSetSurface(holder.getSurface(), renderWidth, renderHeight);
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        NativeBridge.nativeSetSurface(null, 0, 0);
    }
}
