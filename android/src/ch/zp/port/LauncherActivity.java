package ch.zp.port;

import android.app.*;
import android.content.*;
import android.graphics.*;
import android.net.Uri;
import android.os.*;
import android.text.TextUtils;
import android.text.SpannableString;
import android.text.style.ForegroundColorSpan;
import android.view.*;
import android.widget.*;
import org.json.JSONObject;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.IntConsumer;
import static ch.zp.port.Dossier.*;
import static ch.zp.port.GraphicsPrefs.*;
import static ch.zp.port.GameFolders.REQUIRED;

public class LauncherActivity extends Activity {
    private static final int HOME=0, GRAPHICS=1, DRIVERS=2, FILES=3, DIAGNOSTICS=4, OPTIONS=5;
    private static final int PICK_ZIP=71, PICK_FOLDER=72, REQ_ALL_FILES=73;
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private SharedPreferences prefs;
    private GraphicsPrefs gfx;
    private int page, language, focusRow;
    private boolean russian, ready, busy, auto, resumed, custom;
    private File directory;
    private int mask, scanGeneration;
    private boolean turboContact, turboCharacters;
    private long worldCacheBytes;
    private String failure = "", gpu="GPU", api="", driver="", pendingNotice="";
    private JSONObject probe = new JSONObject();
    private Dossier art;
    private FrameLayout root;
    private LinearLayout menu, body;
    private ScrollView scroll;
    private TextView footer, play, message;
    private ProgressBar progress;
    private int left, right, top, bottom;
    private Intent prepared;
    private boolean adreno;
    private int dp(float v) { return Math.round(v*getResources().getDisplayMetrics().density); }
    private String t(String ru, String en) { return russian ? ru : en; }
    private String version() {
        try { return getPackageManager().getPackageInfo(getPackageName(), 0).versionName; }
        catch (Exception e) { return "0.9.1"; }
    }
    private String[] sections() {
        return new String[]{t("ИГРАТЬ","PLAY"),t("Графика","Graphics"),t("Драйверы","Drivers"),
                t("Файлы игры","Game files"),t("Диагностика","Diagnostics"),t("Настройки","Settings")};
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        prefs = getSharedPreferences("zp_launcher_prefs", MODE_PRIVATE);
        gfx = new GraphicsPrefs(prefs.getAll());
        custom = prefs.getBoolean("custom_v9", false);
        language = Math.max(0, Math.min(2, prefs.getInt("language_v9", 2)));
        updateLanguage();
        page = state == null ? HOME : state.getInt("page", HOME);
        auto = state == null && getIntent().getBooleanExtra("auto_launch",false);
        getWindow().setDecorFitsSystemWindows(false);
        root = new FrameLayout(this);
        art = new Dossier(this);
        root.addView(art, new FrameLayout.LayoutParams(-1,-1));
        menu = new LinearLayout(this);
        menu.setOrientation(LinearLayout.VERTICAL);
        root.addView(menu, new FrameLayout.LayoutParams(-1,-1));
        footer = label("", 11, MUTED);
        footer.setSingleLine();
        footer.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        footer.setTypeface(Typeface.MONOSPACE);
        footer.setGravity(Gravity.CENTER_VERTICAL | Gravity.END);
        root.addView(footer,new FrameLayout.LayoutParams(-1, dp(30), Gravity.BOTTOM));
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            Insets safe = insets.getInsets(WindowInsets.Type.displayCutout() | WindowInsets.Type.systemBars());
            left=safe.left; right=safe.right; top=safe.top; bottom=safe.bottom;
            align();
            return insets;
        });
        root.addOnLayoutChangeListener((v,l,t,r,b,ol,ot,or,ob) -> {
            if (r-l!=or-ol || b-t!=ob-ot) align();
        });
        setContentView(root);
        render(false);
    }

    private void updateLanguage() {
        russian = language == 1 || (language == 0 && "ru".equals(Locale.getDefault().getLanguage()));
    }

    @Override public void onWindowFocusChanged(boolean focus) {
        super.onWindowFocusChanged(focus);
        WindowInsetsController c = getWindow().getInsetsController();
        if (focus && c != null) {
            c.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            c.hide(WindowInsets.Type.systemBars());
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putInt("page",page);
    }

    @Override protected void onResume() {
        super.onResume();
        resumed = true;
        if (prepared != null) { enterGame(); return; }
        if (busy) return;
        String recovery = DriverStore.recover(this);
        if (!recovery.isEmpty()) pendingNotice = recovery;
        recoverWorld();
        scan();
    }

    @Override protected void onPause() { resumed=false; super.onPause(); }
    @Override protected void onDestroy() { io.shutdown(); super.onDestroy(); }
    @Override public void onBackPressed() {
        if (busy) return;
        if (page != HOME) navigate(HOME); else super.onBackPressed();
    }

    @Override public boolean dispatchKeyEvent(KeyEvent event) {
        int key=event.getKeyCode();
        if (key==KeyEvent.KEYCODE_BUTTON_B) {
            if (event.getAction()==KeyEvent.ACTION_UP && !event.isCanceled()) onBackPressed();
            return true;
        }
        if (key==KeyEvent.KEYCODE_BUTTON_A && getCurrentFocus()!=null && getCurrentFocus().isClickable()) {
            if (event.getAction()==KeyEvent.ACTION_UP && !event.isCanceled()) getCurrentFocus().performClick();
            return true;
        }
        return super.dispatchKeyEvent(event);
    }

    private void align() {
        int w = root.getWidth(), h = root.getHeight();
        if (w == 0 || h == 0) return;
        art.subpage = page != HOME;
        art.footer = dp(30)+bottom;
        art.margin = left;
        art.invalidate();
        int rightPad = right + Math.min(dp(65), Math.max(dp(20), w/14));
        int leftPad = Math.max(left+dp(12), Math.min(w-rightPad-dp(268),
                Math.round(w*(page==HOME ? .533f : .289f))));
        menu.setPadding(leftPad, top+dp(5), rightPad, art.footer+dp(5));
        footer.setPadding(left+dp(12),0,rightPad,bottom);
        if (footer.getLayoutParams().height != art.footer) {
            footer.getLayoutParams().height = art.footer;
            footer.requestLayout();
        }
    }

    private TextView label(String name, float size, int color) {
        TextView view = new TextView(this);
        view.setText(name);
        view.setTextSize(size);
        view.setTextColor(color);
        view.setGravity(Gravity.CENTER_VERTICAL);
        view.setTypeface(Typeface.create("sans-serif", Typeface.NORMAL));
        return view;
    }

    private TextView action(LinearLayout parent, String name, boolean primary, Runnable fn) {
        TextView v = label(name,primary?24:16,primary?INK:PAPER);
        v.setTypeface(Typeface.create(primary?"sans-serif-condensed":"sans-serif-medium",primary?Typeface.BOLD:Typeface.NORMAL));
        v.setLetterSpacing(primary?.095f:.018f);
        v.setBackground(new Strip(primary));
        v.setPadding(dp(primary?24:16),dp(6),dp(16),dp(6));
        v.setMinHeight(dp(primary?51:48));
        v.setFocusable(true);
        v.setOnClickListener(clicked -> { if (!busy) fn.run(); });
        parent.addView(v,new LinearLayout.LayoutParams(-1,-2));
        return v;
    }
    private TextView action(String name, Runnable fn) { return action(body, name, false, fn); }

    private TextView note(String text) {
        TextView v = label(text,14,MUTED);
        v.setPadding(dp(16),dp(7),dp(10),dp(9));
        v.setLineSpacing(dp(2),1);
        body.addView(v,new LinearLayout.LayoutParams(-1,-2));
        return v;
    }

    private String unlimited() { return t("Без ограничения","Unlimited"); }
    private String fps() { return gfx.fps == 0 ? unlimited() : gfx.fps+" FPS"; }
    private String world() {
        return WORLDS[gfx.world];
    }
    private boolean turbo() { return gfx.characters ? turboCharacters : turboContact; }
    private boolean complete() { return mask == (1 << REQUIRED.length)-1; }
    private String autoName() { return t("Авто","Auto"); }

    private void navigate(int target) {
        focusRow = target == HOME ? page : 0;
        page = target;
        render(true);
    }

    private void render(boolean animate) {
        int offset=scroll==null||animate?0:scroll.getScrollY();
        menu.removeAllViews();
        align();
        footer.setText(gpu+"   /   "+gfx.height+"p   /   "+fps()+"   /   v"+version());
        if (page != HOME) {
            TextView title = action(menu,"‹    "+sections()[page].toUpperCase(russian ? new Locale("ru") : Locale.ENGLISH),false,()->navigate(HOME));
            title.setTextColor(YELLOW);
            title.setLetterSpacing(.08f);
            title.setTypeface(Typeface.create("sans-serif-condensed",Typeface.BOLD));
            title.setTextSize(20);
        }
        progress = new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);
        progress.setIndeterminate(true);
        progress.setVisibility(busy || !ready ? View.VISIBLE : View.GONE);
        menu.addView(progress,new LinearLayout.LayoutParams(-1,dp(5)));
        message = label("",13,YELLOW);
        message.setPadding(dp(12), dp(3), dp(10),dp(3));
        message.setMaxLines(2);
        message.setEllipsize(TextUtils.TruncateAt.END);
        message.setVisibility(View.GONE);
        menu.addView(message);
        scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setVerticalScrollBarEnabled(false);
        menu.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        if (page==HOME) body.setGravity(Gravity.CENTER_VERTICAL);
        scroll.addView(body,new ScrollView.LayoutParams(-1,-2));
        switch (page) {
            case GRAPHICS: graphics(); break;
            case DRIVERS: drivers(); break;
            case FILES: files(); break;
            case DIAGNOSTICS:
                action(t("Скопировать отчёт","Copy report"),this::copyReport);
                note(report()).setTextIsSelectable(true);
                break;
            case OPTIONS:
                choice(t("Язык меню","Menu language"),new String[]{t("Как на устройстве","Device language"),"Русский","English"},
                        language, i -> {
                            language=i;
                            prefs.edit().putInt("language_v9",i).apply();
                            updateLanguage();
                        });
                action(t("Сбросить графику","Reset graphics"),this::reset);
                note("ZERO PARADES    /    Android    "+version());
                break;
            default:
                String[] items = sections();
                play = action(body, "▶   "+items[0],true,this::launchGame);
                play.setGravity(Gravity.CENTER);
                for (int i=1;i<items.length;i++) {
                    int target=i;
                    TextView item=action(items[i],()->navigate(target));
                    item.setCompoundDrawables(new Mark(i,dp(19)),null,null,null);
                    item.setCompoundDrawablePadding(dp(13));
                    int height = getResources().getConfiguration().screenHeightDp;
                    item.setMinHeight(dp(height < 340 ? 44 : height < 440 ? 48 : 54));
                }
                updateStatus();
        }
        if (animate) {
            body.setAlpha(0f); body.setTranslationX(dp(10));
            body.animate().translationX(0).alpha(1).setDuration(155).start();
        }
        LinearLayout content=body;
        scroll.post(()-> {
            if (content!=body) return;
            if (offset>0) scroll.scrollTo(0,offset);
            if (!root.isInTouchMode()) {
                View v = body.getChildAt(focusRow);
                if (v!=null && v.isFocusable()) v.requestFocus();
                else menu.requestFocus(View.FOCUS_DOWN);
            }
        });
    }

    private void updateStatus() {
        if (page!=HOME) return;
        String status = !ready ? t("Проверка устройства…","Checking device…") :
                blocked() ? t("См. диагностику","See diagnostics") :
                !complete() ? t("Нужны файлы игры","Game files required") : "";
        message.setVisibility(status.isEmpty()?View.GONE:View.VISIBLE);
        message.setText(status);
        play.setEnabled(ready && !busy);
        play.setAlpha(!ready || busy ? .65f : 1f);
    }

    private void choice(String name, String[] values, int active, IntConsumer commit) {
        boolean enabled = commit!=null;
        String value=name+"    "+values[active]+(enabled?"  ›":"");
        TextView v = action(value,()->{
            new AlertDialog.Builder(this).setTitle(name).setSingleChoiceItems(values,active,(dialog,i)->{
                dialog.dismiss();
                commit.accept(i);
                if (page == GRAPHICS) saveGraphics();
                render(false);
            }).show();
        });
        if (enabled) {
            SpannableString styled = new SpannableString(value);
            styled.setSpan(new ForegroundColorSpan(YELLOW),name.length(),styled.length(),0);
            v.setText(styled);
        }
        v.setOnFocusChangeListener((view,has)-> { if (has) focusRow=body.indexOfChild(view); });
        if (!enabled) {v.setEnabled(false); v.setFocusable(false); v.setTextColor(MUTED);}
    }

    private void graphics() {
        String[] profiles = {t("Экономия","Battery saver"),t("Баланс","Balanced"),
                t("Плавность 40 FPS","Smooth 40 FPS"),t("Качество","Quality"),t("Пользовательский","Custom")};
        choice(t("Профиль","Profile"),profiles,custom?4:gfx.profile(),i -> {
            custom=i==4;
            if (!custom) gfx.preset(i);
        });
        choice(t("Разрешение","Resolution"),new String[]{"360p","480p","540p","720p","900p","1080p"},
                index(HEIGHTS,gfx.height),i->{custom=true; gfx.height=HEIGHTS[i];});
        choice(t("Формат экрана","Aspect ratio"),new String[]{t("По экрану","Fit screen"),"16:9"},
                gfx.classic?1:0,i->{custom=true; gfx.classic=i==1;});
        choice(t("Лимит FPS","Frame limit"),new String[]{"24 FPS","30 FPS","40 FPS","45 FPS","60 FPS",unlimited()},
                index(FPS,gfx.fps),i->{custom=true; gfx.fps=FPS[i];});
        choice(t("Режим вывода","Presentation"),new String[]{t("Авто (как в игре)","Auto (game default)"),"Mailbox","FIFO"},
                gfx.present,i->{custom=true; gfx.present=i;});
        choice(t("Детализация мира","World"),WORLDS,gfx.world,i->{custom=true; gfx.world=i;});
        if (gfx.world==3 && !turbo()) note(t("При первом запуске Turbo оптимизирует файлы мира на устройстве (~30–60 сек, требуется ~3,2 ГБ свободно).",
                "On first launch, Turbo optimizes world files on-device (~30–60 s, requires ~3.2 GiB free space)."));
        choice(t("Текстуры","Textures"),TEXTURES,gfx.world!=3 && gfx.high?1:0,
                gfx.world==3?null:i->{custom=true; gfx.high=i==1;});
        choice(t("Тени Turbo","Turbo shadows"),new String[]{t("Контактные","Contact"),t("Персонажи","Characters")},
                gfx.characters?1:0,gfx.world!=3?null:i->{custom=true; gfx.characters=i==1;});
        choice(t("Потоки Unity","Unity workers"),new String[]{autoName(),"2","3","4"},
                index(WORKERS,gfx.workers),i->{custom=true; gfx.workers=WORKERS[i];});
        choice(t("Привязка ядер CPU","CPU core pinning"),
                new String[]{t("Выделенные ядра","Pinned cores"),t("Планировщик Android (EAS)","Android EAS / ADPF")},
                gfx.pinCores?0:1,i->{custom=true; gfx.pinCores=i==0;});
        action(t("Очистить кэш Vulkan","Clear Vulkan cache")+"   ·   "+size(DriverStore.cacheBytes(this)),
                ()->confirm(t("Очистить кэш Vulkan?","Clear Vulkan cache?"), ()->{
                    try { DriverStore.clearCache(this); render(false); } catch (Exception e) { error(e); }
                }));
        action(t("Сбросить графику","Reset graphics"),this::reset);
    }

    private void reset() {
        confirm(t("Восстановить профиль «Баланс»?","Restore the Balanced profile?"),()->{
            gfx.preset(1);
            custom=false;
            saveGraphics();
            render(false);
        });
    }
    private void saveGraphics() {
        prefs.edit().putInt("height_v9",gfx.height).putBoolean("classic_v9",gfx.classic)
                .putBoolean("custom_v9",custom).putInt("workers_v9",gfx.workers)
                .putInt("world_mode_v6",gfx.world).putBoolean("turbo_characters",gfx.characters)
                .putBoolean("low_vram_v1",!gfx.high).putBoolean("prefer_fifo_v1",gfx.present==2)
                .putInt("present_v9",gfx.present).putInt("fps_limit_v8",gfx.fps)
                .putBoolean("cap_30",gfx.fps!=0).putBoolean("pin_cores_v10",gfx.pinCores).apply();
    }

    private void recoverWorld() {
        File marker = new File(getFilesDir(),"world-recovery");
        if (!marker.exists()) return;
        try (FileInputStream in = new FileInputStream(marker)) {
            int target = recoveredMode(gfx.world,in.read());
            if (target != gfx.world) {
                if (target==4) gfx.characters=true; else gfx.world=target;
                saveGraphics();
                toast(t("Восстановлена графика после сбоя Turbo","Graphics recovered after a Turbo issue"));
            }
            marker.delete();
        } catch (IOException ignored) {}
    }

    private void toast(String text) { Toast.makeText(this,text,Toast.LENGTH_LONG).show(); }
    private void error(Throwable e) {
        new AlertDialog.Builder(this).setTitle(t("Ошибка","Error")).setMessage(e.toString()).setPositiveButton("OK",null).show();
    }
    private void confirm(String text,Runnable run) {
        new AlertDialog.Builder(this).setMessage(text).setNegativeButton(t("Отмена","Cancel"),null)
                .setPositiveButton("OK",(d,i)->run.run()).show();
    }
    private void select(String id) {
        try {
            DriverStore.select(this,id);
            toast(t("Драйвер применится при следующем запуске игры.","Driver will apply on the next game start."));
            render(false);
        } catch (Exception e) { error(e); }
    }

    private String a8xxWarning() {
        return t("Turnip A8XX Draft — экспериментальная сборка. Автор предупреждает о сбоях в других приложениях вплоть до перезагрузки телефона. Рекомендуем системный драйвер.",
                "Turnip A8XX Draft is experimental. The author reports that other apps may crash until you reboot the phone. We recommend the system driver.");
    }

    private void activateDriver(DriverStore.Entry entry) {
        if (!adreno) return;
        if (entry.name.equalsIgnoreCase("Turnip A8XX Draft"))
            confirm(a8xxWarning()+"\n\n"+t("Включить всё равно?","Activate anyway?"),()->select(entry.id));
        else select(entry.id);
    }

    private void downloadDriver() {
        String releases="https://github.com/K11MCH1/AdrenoToolsDrivers/releases";
        String release=releases+"/download/v26.0.0-rc08/";
        String[] links={release+"Turnip_v26.0.0_R8.zip",release+"turnip_a8xx.zip",releases+"?q=turnip"};
        String[] items={"Mesa Turnip 26.0.0 R8  ·  Adreno 6xx / 7xx",
                "Turnip A8XX Draft  ·  "+t("Экспериментальный","Experimental"),
                t("Другие сборки на GitHub","More releases on GitHub")};
        new AlertDialog.Builder(this).setTitle(t("Скачать с GitHub","Download from GitHub"))
                .setItems(items,(d,i)->{
                    Runnable open=()->{
                        try { startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(links[i]))); }
                        catch (ActivityNotFoundException e) { error(e); }
                    };
                    if (i==1) confirm(a8xxWarning()+"\n\n"+t("Скачать ZIP?","Download ZIP?"),open);
                    else open.run();
                }).setNegativeButton(t("Отмена","Cancel"),null).show();
    }

    private void drivers() {
        note(gpu+"   /   Vulkan "+api+"\n"+driver);
        if (!ready) return;
        String id = adreno ? DriverStore.selected(this) : "";
        action((id.isEmpty()?"✓  ":"")+t("Системный","System"),()->select(""));
        if (!adreno) {
            note(t("Здесь работает системный драйвер. ZIP можно сохранить, но включить Turnip можно только на Adreno.",
                    "This GPU uses the system driver. You can save ZIP packages here. Only Adreno can run Turnip."));
        }
        action(t("Скачать Turnip  ↗  GitHub","Download Turnip  ↗  GitHub"),this::downloadDriver);
        action(t("+  Импорт Turnip ZIP","+  Import Turnip ZIP"),()->{
            Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("*/*");
            try { startActivityForResult(picker,PICK_ZIP); }
            catch (ActivityNotFoundException e) { error(e); }
        }).setTextColor(YELLOW);
        for (DriverStore.Entry entry : DriverStore.list(this)) {
            String title=entry.name+"  "+entry.version;
            String remove=t("Удалить","Remove");
            String[] options=adreno ? new String[]{t("Выбрать","Select"),remove} : new String[]{remove};
            action((id.equals(entry.id)?"✓  ":"")+title+"   ›",()->new AlertDialog.Builder(this)
                    .setTitle(title).setItems(options,(d,i)->{
                        if (adreno && i==0) activateDriver(entry);
                        else confirm(t("Удалить драйвер?","Remove driver?")+"\n"+title,()->{
                            try { DriverStore.remove(this,entry.id); render(false); } catch (Exception e) { error(e); }
                        });
                    }).show());
        }
        note(t("Скачайте ZIP через браузер и выберите его через «Импорт». Драйвер выполняет код на устройстве. Используйте только доверенные источники.",
                "Download a ZIP in your browser, then choose Import. Drivers run code on your device. Use only trusted sources."));
    }

    @Override protected void onActivityResult(int request,int result,Intent data) {
        super.onActivityResult(request,result,data);
        if (request==REQ_ALL_FILES) {
            if (Environment.isExternalStorageManager()) {
                launchSystemFolderPicker();
            } else {
                toast(t("Доступ ко всем файлам не выдан — можно выбрать папку OBB приложения",
                        "All files access not granted — you can still use the app OBB folder"));
            }
            return;
        }
        if (request==PICK_FOLDER) {
            if (result!=RESULT_OK || data==null || data.getData()==null) return;
            handlePickedFolderUri(data.getData());
            return;
        }
        if (request!=PICK_ZIP || result!=RESULT_OK || data==null || data.getData()==null) return;
        Uri uri=data.getData();
        working(t("Проверка ZIP…","Checking ZIP…"));
        io.submit(()-> {
            try {
                DriverStore.Entry e=DriverStore.install(this,uri);
                post(()->{
                    finishWork();
                    if (adreno) confirm(t("Выбрать этот драйвер?","Select this driver?")+"\n"+e.name+"  "+e.version,()->activateDriver(e));
                    else toast(t("Драйвер сохранён","Driver saved")+" · "+e.name);
                });
            } catch (Exception e) { failed(e); }
        });
    }

    private static String size(long n) {
        if (n<0) return "—";
        return n>=(1L<<30) ? String.format(Locale.US,"%.1f GiB",n/1073741824d) :
                String.format(Locale.US,"%.1f MiB",n/1048576d);
    }
    private String mark(boolean yes) { return yes ? "✓  " : "–  "; }

    private String fileStatus() {
        if (directory==null) return t("Проверка…","Checking…");
        File external = getExternalFilesDir(null);
        StringBuilder text=new StringBuilder(directory.toString()).append("\n\n");
        for (int i=0;i<REQUIRED.length;i++)
            text.append(mark((mask & (1<<i))!=0)).append(REQUIRED[i]).append("\n");
        boolean unifiedTurbo = external != null && new File(external,"world-turbo/verified.txt").isFile();
        return text+"\n"+t("Оптимизация мира","World optimization")+"\n"
                +mark(unifiedTurbo)+"Turbo (on-device)"+(worldCacheBytes>0?" · "+size(worldCacheBytes):"")+"\n"
                +mark(turboContact)+"Turbo · Contact\n"+mark(turboCharacters)+"Turbo · Characters\n"
                +mark(new File(external,"vtcache/tiles.pack").isFile())+"VT · tiles.pack\n"
                +mark(new File(external,"world-full-v62.bin").isFile() &&
                      new File(external,"world-full-v62.bin.idx").isFile())+"AOT · world-full-v62\n\n"
                +t("Свободно для кэша  ","Cache space available  ")+size(getCacheDir().getUsableSpace())
                +"\n"+t("Свободно для игры  ","Game storage available  ")+size(
                        directory.isDirectory()?directory.getUsableSpace():external==null?-1:external.getUsableSpace());
    }
    private List<File> gameRoots() {
        return GameFolders.roots(getExternalFilesDir(null),getObbDirs(),new File("/sdcard/ZeroParades"));
    }

    private void setFolder(File dir) {
        prefs.edit().putString(GameFolders.KEY,dir==null?"":dir.getAbsolutePath()).apply();
        directory=null;
        mask=0;
        scan();
        render(false);
    }

    private File[] storageVolumeHints() {
        List<File> hints = new ArrayList<>();
        File[] ext = getExternalFilesDirs(null);
        if (ext != null) Collections.addAll(hints, ext);
        File[] obb = getObbDirs();
        if (obb != null) Collections.addAll(hints, obb);
        return hints.toArray(new File[0]);
    }

    private Uri initialExplorerUri() {
        File primary = Environment.getExternalStorageDirectory();
        String rel = "Android/obb/" + getPackageName();
        if (directory != null && primary != null) {
            String base = primary.getAbsolutePath().replace('\\', '/');
            String cur = directory.getAbsolutePath().replace('\\', '/');
            if (cur.equals(base)) {
                rel = "";
            } else if (cur.startsWith(base + "/")) {
                rel = cur.substring(base.length() + 1);
            }
        }
        String docId = rel.isEmpty() ? "primary:" : "primary:" + rel;
        return android.provider.DocumentsContract.buildDocumentUri("com.android.externalstorage.documents", docId);
    }

    private void requestAllFilesAccess() {
        Intent intent = new Intent(android.provider.Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                Uri.parse("package:" + getPackageName()));
        try {
            startActivityForResult(intent, REQ_ALL_FILES);
        } catch (ActivityNotFoundException e) {
            try {
                startActivityForResult(new Intent(android.provider.Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION), REQ_ALL_FILES);
            } catch (ActivityNotFoundException ex) {
                launchSystemFolderPicker();
            }
        }
    }

    private void openExplorerFolderPicker() {
        File obb = getObbDir();
        if (obb != null) obb.mkdirs();
        if (!Environment.isExternalStorageManager()) {
            new AlertDialog.Builder(this)
                    .setTitle(t("Доступ к файлам","File access"))
                    .setMessage(t("Чтобы выбрать любую папку через проводник (OBB, Games, Download, SD-карта), разрешите приложению доступ ко всем файлам.",
                            "To pick any folder via the system file explorer (OBB, Games, Download, SD card), grant All Files Access."))
                    .setPositiveButton(t("Разрешить","Grant access"), (d, i) -> requestAllFilesAccess())
                    .setNeutralButton(t("Открыть проводник","Open explorer"), (d, i) -> launchSystemFolderPicker())
                    .setNegativeButton(t("Отмена","Cancel"), null)
                    .show();
            return;
        }
        launchSystemFolderPicker();
    }

    private void launchSystemFolderPicker() {
        File obb = getObbDir();
        if (obb != null) obb.mkdirs();
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                | Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION
                | Intent.FLAG_GRANT_PREFIX_URI_PERMISSION);
        Uri initial = initialExplorerUri();
        if (initial != null) {
            intent.putExtra(android.provider.DocumentsContract.EXTRA_INITIAL_URI, initial);
        }
        try {
            startActivityForResult(intent, PICK_FOLDER);
        } catch (ActivityNotFoundException e) {
            toast(t("Системный проводник недоступен — открыт встроенный выбор",
                    "System file explorer unavailable — using built-in picker"));
            chooseFolder();
        }
    }

    private void handlePickedFolderUri(Uri uri) {
        try {
            getContentResolver().takePersistableUriPermission(uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        } catch (Exception ignored) {}
        File resolved = null;
        if ("file".equalsIgnoreCase(uri.getScheme()) && uri.getPath() != null) {
            resolved = new File(uri.getPath());
        } else {
            try {
                String docId = android.provider.DocumentsContract.getTreeDocumentId(uri);
                resolved = GameFolders.resolveDocumentTreeId(docId, Environment.getExternalStorageDirectory(), storageVolumeHints());
            } catch (Exception ignored) {}
        }
        if (resolved == null) {
            new AlertDialog.Builder(this)
                    .setTitle(t("Не удалось определить путь","Could not resolve folder path"))
                    .setMessage(t("Выберите папку во внутренней памяти или на SD-карте (не в облаке).",
                            "Please pick a folder on internal storage or SD card (not cloud storage)."))
                    .setPositiveButton("OK", null)
                    .show();
            return;
        }
        File chosen = GameFolders.resolvePickedFolder(resolved);
        setFolder(chosen);
        toast(t("Выбрана папка: ","Selected folder: ") + chosen.getAbsolutePath());
        if (!Environment.isExternalStorageManager()
                && !GameFolders.isAppScopedPath(chosen, getExternalFilesDir(null), getObbDirs())) {
            new AlertDialog.Builder(this)
                    .setTitle(t("Нужен доступ к файлам","File access required"))
                    .setMessage(t("Для чтения файлов игры из выбранной папки разрешите доступ ко всем файлам.",
                            "Grant All Files Access so the game engine can read files from the chosen folder."))
                    .setPositiveButton(t("Разрешить","Grant access"), (d, i) -> requestAllFilesAccess())
                    .setNegativeButton(t("Позже","Later"), null)
                    .show();
        }
    }

    private void chooseFolder() {
        List<File> roots=gameRoots();
        String path=prefs.getString(GameFolders.KEY,"");
        String[] items=new String[roots.size()+2];
        items[0]=mark(path.isEmpty())+t("Автопоиск","Auto detect");
        items[1]="📂  "+t("Выбрать через проводник…","Open in file explorer…");
        for (int i=0;i<roots.size();i++) {
            File root=roots.get(i);
            boolean obb="obb".equals(root.getParentFile().getName());
            String name=obb?"OBB":root.getName();
            items[i+2]=mark(path.equals(root.getPath()) || path.startsWith(root.getPath()+"/"))
                    +name+"   ›\n"+root;
        }
        new AlertDialog.Builder(this).setTitle(t("Папка игры","Game folder")).setItems(items,(d,i)->{
            if (i==0) setFolder(null);
            else if (i==1) openExplorerFolderPicker();
            else {
                File root=roots.get(i-2);
                browseFolder(root,root);
            }
        }).setNegativeButton(t("Отмена","Cancel"),null).show();
    }

    private void browseFolder(File root,File dir) {
        working(t("Чтение папки…","Reading folder…"));
        io.submit(()->{
            try {
                File[] children=GameFolders.children(dir);
                int count=Integer.bitCount(GameFolders.check(dir));
                String[] items=new String[children.length+1];
                items[0]="↑  "+t("Назад","Back");
                for (int i=0;i<children.length;i++) items[i+1]=children[i].getName()+"   ›";
                post(()->{
                    finishWork();
                    new AlertDialog.Builder(this)
                            .setTitle(dir+"\n"+t("Найдено файлов игры","Game files found")+"   "+count+"/"+REQUIRED.length)
                            .setItems(items,(d,i)->{
                                if (i!=0) browseFolder(root,children[i-1]);
                                else if (dir.equals(root)) chooseFolder();
                                else browseFolder(root,dir.getParentFile());
                            })
                            .setNegativeButton(t("Отмена","Cancel"),null)
                            .setPositiveButton(t("Выбрать папку","Use this folder"),(d,i)->setFolder(dir)).show();
                });
            } catch (Exception e) { failed(e); }
        });
    }

    private void files() {
        action(t("Выбрать папку через проводник (OBB / игра)  ›","Choose folder in file explorer (OBB / game)  ›"),this::openExplorerFolderPicker).setTextColor(YELLOW);
        action(t("Папки приложения / OBB / Автопоиск  ›","App / OBB folders / Auto detect  ›"),this::chooseFolder);
        note(prefs.getString(GameFolders.KEY,"").isEmpty()?t("Автопоиск","Auto detect"):t("Выбрано вручную","Manual selection"));
        action(t("Проверить заново","Rescan files"),this::scan);
        if (worldCacheBytes > 0) {
            action(t("Очистить кэш мира (Turbo / Performance)","Clear world cache (Turbo / Performance)")+"   ·   "+size(worldCacheBytes),
                    ()->confirm(t("Удалить оптимизированный кэш мира? При следующем запуске в режиме Turbo он создастся заново.",
                            "Remove optimized world cache? It will be rebuilt automatically on next Turbo launch."), ()->{
                        File ext = getExternalFilesDir(null);
                        if (ext != null && NativeBridge.isLoaded()) {
                            String err = NativeBridge.nativeClearWorldCache(ext.getAbsolutePath(), getCacheDir().getAbsolutePath());
                            if (!err.isEmpty()) toast(err);
                            else toast(t("Кэш мира очищен","World cache cleared"));
                        }
                        scan();
                    }));
        }
        if (ready && !complete()) {
            note(t("Скопируйте файлы ПК-версии (~11,8 ГБ без _extras) в папку game, OBB или любую другую папку и выберите её через проводник.",
                    "Copy the PC game files (~11.8 GB without _extras) into the game, OBB, or any local folder and select it in the file explorer.")
                    +"\n"+new File(getExternalFilesDir(null),"game")+"\n"+getObbDir());
        }
        note(fileStatus()).setTextIsSelectable(true);
    }
    private String report() {
        return "ZERO PARADES "+version()+"\n"+Build.MANUFACTURER+" "+Build.MODEL+" · Android "+Build.VERSION.RELEASE+
                " · "+Build.SOC_MODEL+"\n"+TextUtils.join(", ",Build.SUPPORTED_ABIS)+"\n"+
                "GPU · "+gpu+"\nVulkan · "+api+"\n"+driver+"\n"+
                "RAM · "+size(probe.optLong("ram",-1))+"\n"+
                t("Страница памяти","Page size")+" · "+probe.optInt("page")+" B   /   LSE · "+probe.optBoolean("lse")+"\n"+
                resolution()+" · "+fps()+" · "+world()+"\n"+
                t("Последний запуск","Last run")+" · "+DriverStore.lastRun(this)+"\n"+
                (failure.isEmpty()?"":failure+"\n")+"\n"+fileStatus();
    }
    private void copyReport() {
        getSystemService(ClipboardManager.class).setPrimaryClip(ClipData.newPlainText("ZERO PARADES",report()));
        toast(t("Отчёт скопирован","Report copied"));
    }

    private void post(Runnable fn) { runOnUiThread(()-> { if (!isFinishing() && !isDestroyed()) fn.run(); }); }
    private void finishWork() {
        busy=false;
        render(false);
        // The system can recreate us while the file picker is in front, before the first scan.
        if (!ready) scan();
    }
    private void failed(Exception e) { post(()-> { getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON); finishWork(); error(e); }); }
    private void working(String title) {
        busy=true;
        message.setVisibility(View.VISIBLE);
        message.setText(title);
        progress.setVisibility(View.VISIBLE);
        progress.setIndeterminate(true);
        if (play!=null) play.setEnabled(false);
    }

    private void scan() {
        ready=false;
        int generation=++scanGeneration;
        progress.setVisibility(View.VISIBLE);
        updateStatus();
        io.submit(()->{
            File external = getExternalFilesDir(null);
            File dir=GameFolders.choose(gameRoots(),prefs.getString(GameFolders.KEY,""));
            int bits=GameFolders.check(dir);
            boolean contact = false, characters = false;
            long cacheSz = 0;
            if (NativeBridge.isLoaded() && external != null) {
                String g = dir.getAbsolutePath(), f = external.getAbsolutePath(), c = getCacheDir().getAbsolutePath();
                contact = NativeBridge.nativeCheckWorldReady(g, f, c, 3);
                characters = NativeBridge.nativeCheckWorldReady(g, f, c, 4);
                cacheSz = NativeBridge.nativeWorldCacheBytes(f, c);
            }
            JSONObject result;
            try {
                if (!NativeBridge.isLoaded()) throw new UnsatisfiedLinkError("libzpdriver.so / libzpruntime.so");
                result= new JSONObject(NativeBridge.nativeProbe());
            } catch (Exception | LinkageError e) {
                result=new JSONObject(Collections.singletonMap("error",e.toString()));
            }
            JSONObject hw=result;
            boolean cReady=contact, chReady=characters;
            long wBytes=cacheSz;
            post(()->{
                if (generation!=scanGeneration) return;
                directory=dir;
                mask=bits;
                turboContact=cReady;
                turboCharacters=chReady;
                worldCacheBytes=wBytes;
                probe=hw;
                gpu=hw.optString("gpu","GPU");
                driver=hw.optString("driver","—");
                api=hw.optString("api","—");
                failure=external==null?t("Хранилище недоступно","Storage unavailable"):hw.optString("error","");
                adreno=hw.optBoolean("adreno");
                ready=true;
                if (!busy) render(false);
                if (!pendingNotice.isEmpty() && resumed) {
                    auto=false;
                    new AlertDialog.Builder(this).setTitle(t("Восстановление","Recovery")).setMessage(pendingNotice)
                            .setPositiveButton("OK",null).show();
                    pendingNotice="";
                }
                if (auto && resumed) { auto=false; launchGame(); }
            });
        });
    }

    private String resolution() { return renderWidth()+" × "+gfx.height; }
    private int renderWidth() {
        android.util.DisplayMetrics dm=new android.util.DisplayMetrics();
        getWindowManager().getDefaultDisplay().getRealMetrics(dm);
        return gfx.width(dm.widthPixels,dm.heightPixels);
    }
    private String seedBundledAot() throws IOException {
        String path="aot/zp-aot-arm64.bin";
        File file=new File(getCacheDir(),"aot/zp-aot-v6-arm64.bin");
        long apkUpdated = 0;
        try {
            apkUpdated = getPackageManager().getPackageInfo(getPackageName(), 0).lastUpdateTime;
        } catch (Exception ignored) {}
        long length = -1;
        try (android.content.res.AssetFileDescriptor afd = getAssets().openFd(path)) {
            length = afd.getLength();
        } catch (FileNotFoundException e) {
            // Asset may be compressed (openFd throws) or genuinely absent; verify with open().
            try (InputStream probe = getAssets().open(path)) {
                android.util.Log.w("ZeroParadesPort", "[aot-seed] openFd failed (compressed asset?), falling back to stream extract");
            } catch (FileNotFoundException missing) {
                android.util.Log.w("ZeroParadesPort", "[aot-seed] bundled AOT asset not found");
                return "";
            }
        }
        boolean fresh = apkUpdated == 0 || file.lastModified() >= apkUpdated;
        boolean sizeOk = length > 32 ? file.length() == length : file.length() > 32;
        if (file.isFile() && sizeOk && fresh) {
            byte[] hdr = new byte[8];
            try (DataInputStream in=new DataInputStream(new FileInputStream(file))) {
                in.readFully(hdr);
                if (Arrays.equals(hdr,"ZPAOT005".getBytes(java.nio.charset.StandardCharsets.US_ASCII))) {
                    android.util.Log.i("ZeroParadesPort", "[aot-seed] cached path=" + file.getAbsolutePath() + " bytes=" + file.length());
                    return file.getAbsolutePath();
                }
            }
        }
        Files.createDirectories(file.getParentFile().toPath());
        File tmp=File.createTempFile("aot",".part",file.getParentFile());
        try {
            try (InputStream in=getAssets().open(path); FileOutputStream out=new FileOutputStream(tmp)) {
                byte[] buf=new byte[262144];
                long total=0;
                for(int n;(n=in.read(buf))>0;) {
                    out.write(buf,0,n);
                    total+=n;
                    if (length > 0) {
                        int percent=(int)(total*100/Math.max(1,length));
                        post(()->{ progress.setIndeterminate(false); progress.setProgress(percent); });
                    }
                }
                if (length > 0 && total!=length) throw new EOFException(path);
                if (total <= 32) throw new EOFException(path);
            }
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            if (apkUpdated > 0) file.setLastModified(Math.max(System.currentTimeMillis(), apkUpdated));
        } finally { tmp.delete(); }
        android.util.Log.i("ZeroParadesPort", "[aot-seed] extracted path=" + file.getAbsolutePath() + " bytes=" + file.length());
        return file.getAbsolutePath();
    }

    private boolean blocked() {
        return !failure.isEmpty() && !(adreno && !DriverStore.selected(this).isEmpty()
                && probe.optBoolean("lse") && getExternalFilesDir(null)!=null);
    }

    private void launchGame() {
        if (busy || !ready) return;
        if (blocked()) {
            navigate(DIAGNOSTICS);
            return;
        }
        if (!complete()) { navigate(FILES); return; }
        recoverWorld();
        working(t("Подготовка игры…","Preparing game…"));
        boolean benchmark = getIntent().getBooleanExtra("benchmark", false);
        int workers = benchmark ? getIntent().getIntExtra("workers", 3) : gfx.workers;
        if (index(WORKERS,workers)<0) workers=3;
        int target = benchmark && getIntent().hasExtra("cap_30") ?
                (getIntent().getBooleanExtra("cap_30", true) ? 30 : 0) : gfx.fps;
        boolean limit = target != 0;
        File saveDir = new File(getExternalFilesDir(null),
                getIntent().getBooleanExtra("trial_v6", false) ? "trial_v6" :
                benchmark ? "benchmark_v4_" + getIntent().getIntExtra("stream_flags",3) + "_" + workers + (limit ? "_stable" : "_unlimited") : "saves");
        Intent intent = new Intent(this, GameActivity.class);
        intent.putExtra("game_dir", directory.getAbsolutePath());
        intent.putExtra("save_dir", saveDir.getAbsolutePath());
        intent.putExtra("cache_dir", getCacheDir().getAbsolutePath());
        intent.putExtra("width",renderWidth());
        intent.putExtra("height",gfx.height);
        intent.putExtra("low_vram",gfx.world==3 || !gfx.high);
        intent.putExtra("present_mode",gfx.present);
        intent.putExtra("prefer_fifo",gfx.present==2);
        intent.putExtra("cap_30",limit);
        intent.putExtra("fps_limit",target);
        intent.putExtra("workers",workers);
        intent.putExtra("compact", !benchmark || getIntent().getBooleanExtra("compact", true));
        intent.putExtra("profile",benchmark);
        intent.putExtra("vt_mode",benchmark ? getIntent().getIntExtra("vt_mode", 2) : 2);
        int defaultStreamFlags = 9 | (gfx.pinCores ? 2 : 0) | 32 | 64 | 128;
        intent.putExtra("stream_flags",getIntent().getIntExtra("stream_flags",defaultStreamFlags));
        intent.putExtra("world_mode",gfx.mode());
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        io.submit(()->{
            try {
                Files.createDirectories(saveDir.toPath());
                intent.putExtra("aot_path",seedBundledAot());
                int mode = gfx.mode();
                File ext = getExternalFilesDir(null);
                if (mode >= 1 && ext != null && NativeBridge.isLoaded()) {
                    String g = directory.getAbsolutePath();
                    String f = ext.getAbsolutePath();
                    String c = getCacheDir().getAbsolutePath();
                    if (!NativeBridge.nativeCheckWorldReady(g, f, c, mode)) {
                        final boolean[] polling = {true};
                        final Handler pollHandler = new Handler(Looper.getMainLooper());
                        final Runnable pollTask = new Runnable() {
                            @Override public void run() {
                                if (!polling[0] || isFinishing() || isDestroyed()) return;
                                String raw = NativeBridge.nativeGetPrepareProgress();
                                int sep = raw.indexOf('|');
                                int pct = 0;
                                String lbl = raw;
                                if (sep > 0) {
                                    try { pct = Integer.parseInt(raw.substring(0, sep)); } catch (Exception ignored) {}
                                    lbl = raw.substring(sep + 1);
                                }
                                progress.setIndeterminate(pct <= 0);
                                if (pct > 0) progress.setProgress(pct);
                                if (!lbl.isEmpty()) {
                                    message.setVisibility(View.VISIBLE);
                                    message.setText(t("Оптимизация (1 раз): ","Optimizing (one-time): ") + lbl + " · " + pct + "%");
                                }
                                pollHandler.postDelayed(this, 200);
                            }
                        };
                        pollHandler.post(pollTask);
                        String err;
                        try {
                            err = NativeBridge.nativePrepareWorld(g, f, c, mode);
                        } finally {
                            polling[0] = false;
                            pollHandler.removeCallbacks(pollTask);
                        }
                        if (err != null && !err.isEmpty()) {
                            android.util.Log.w("ZeroParadesPort", "[turbo-builder] mode=" + mode + " failed: " + err);
                            String fallbackErr = err;
                            if (mode >= 3) {
                                mode = 2;
                                if (!NativeBridge.nativeCheckWorldReady(g, f, c, 2)) {
                                    String err2 = NativeBridge.nativePrepareWorld(g, f, c, 2);
                                    if (err2 != null && !err2.isEmpty()) mode = 0;
                                }
                            } else {
                                mode = 0;
                            }
                            int finalMode = mode;
                            post(() -> toast(t("Переход на режим ","Falling back to ") + WORLDS[Math.min(finalMode, 3)] + ": " + fallbackErr));
                        }
                    }
                    intent.putExtra("world_mode", mode);
                }
                post(()-> {prepared=intent; if(resumed) enterGame();});
            } catch (Exception e) { failed(e); }
        });
    }
    private void enterGame() {
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        Intent launch=prepared;
        prepared=null;
        busy=false;
        startActivity(launch);
    }
}
