package ch.zp.port;

import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.system.Os;
import android.system.OsConstants;
import android.util.Log;
import org.json.JSONObject;

import java.io.*;
import java.nio.channels.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

final class DriverStore {
    static final class Entry {
        final String id, name, version;
        Entry(File dir) throws Exception {
            DriverPackage p=new DriverPackage(dir,Build.VERSION.SDK_INT);
            id=dir.getName(); name=p.name; version=p.version;
        }
    }

    private static File root(Context c) { return c.getDir("turnip",0); }
    private static File state(Context c,String key) {return new File(c.getFilesDir(),"gpu-"+key);}
    private static boolean validId(String id) {return id.matches("[a-f0-9]{64}");}
    private static String read(File f) {
        try {
            if (f.length()>4096) return "";
            return new String(Files.readAllBytes(f.toPath()),StandardCharsets.UTF_8);
        } catch (IOException ignored) {return "";}
    }

    private static void write(File f,String value) throws IOException {
        File tmp=File.createTempFile("gpu",".part",f.getParentFile());
        try {
            Files.write(tmp.toPath(),value.getBytes(StandardCharsets.UTF_8));
            Files.move(tmp.toPath(),f.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        } finally { tmp.delete(); }
    }

    static String selected(Context c) {
        String id=read(state(c,"selected"));
        return validId(id) && new File(root(c),id).isDirectory() ? id : "";
    }

    static void select(Context c,String id) {
        if (!id.isEmpty() && (!validId(id) || !new File(root(c),id).isDirectory()))
            throw new IllegalArgumentException("Invalid driver");
        try {write(state(c,"selected"),id);}
        catch(IOException e) {throw new IllegalStateException(e);}
    }

    static List<Entry> list(Context c) {
        List<Entry> result=new ArrayList<>();
        File[] files=root(c).listFiles();
        if (files!=null) for (File dir:files) if(validId(dir.getName())) {
            try {result.add(new Entry(dir));} catch(Exception e) {Log.w("ZeroParades","Driver metadata",e);}
        }
        result.sort(Comparator.comparing(e->e.name));
        return result;
    }

    private static void deleteFlat(File dir) throws IOException {
        File[] children=dir.listFiles();
        if (children!=null) for(File f:children) Files.delete(f.toPath());
        Files.deleteIfExists(dir.toPath());
    }

    static Entry install(Context c,Uri uri) throws Exception {
        // Storing a package does not activate it. open() verifies Adreno in the game process.
        if (!"content".equals(uri.getScheme())) throw new IOException("Choose a local ZIP document");
        File tmp=Files.createTempDirectory(root(c).toPath(),"import-").toFile();
        try(InputStream input=c.getContentResolver().openInputStream(uri)) {
            if (input==null) throw new IOException("ZIP unavailable");
            DriverPackage.extract(input,tmp,Build.VERSION.SDK_INT,(int)Os.sysconf(OsConstants._SC_PAGESIZE));
            File dest=new File(root(c),DriverPackage.digest(tmp));
            if (!dest.isDirectory()) Files.move(tmp.toPath(),dest.toPath(),StandardCopyOption.ATOMIC_MOVE);
            return new Entry(dest);
        } finally { deleteFlat(tmp); }
    }

    static void remove(Context c,String id) throws IOException {
        if (!validId(id)) throw new IOException("Invalid ID");
        if (id.equals(selected(c))) select(c,"");
        deleteFlat(new File(root(c),id));
    }

    // Files, not cross-process SharedPreferences. The OS releases the lock on process death.
    private static FileChannel channel;
    private static FileLock session;
    private static String activeId="";
    private static String lastMode="";
    private static boolean running(Context c) throws IOException {
        try (FileChannel f=new RandomAccessFile(state(c,"session"),"rw").getChannel();
             FileLock lock=f.tryLock()) { return lock==null; }
        catch(OverlappingFileLockException busy) {return true;}
    }

    static String recover(Context c) {
        try {
            File pending=state(c,"pending");
            if (pending.isFile() && !running(c)) {
                if (read(pending).equals(selected(c))) select(c,"");
                Files.deleteIfExists(pending.toPath());
                return "Turnip → System Vulkan";
            }
            File report=state(c,"error");
            String error=read(report);
            if (!error.isEmpty()) report.delete();
            return error;
        } catch(Exception e) {return e.toString();}
    }

    static long open(Context c) throws Exception {
        channel=new RandomAccessFile(state(c,"session"),"rw").getChannel();
        session=channel.tryLock();
        if (session==null) throw new IOException("Game already running");
        String id=selected(c);
        if (!id.isEmpty()) {
            write(state(c,"pending"),id);
            try {
                if (!new JSONObject(NativeBridge.nativeProbe()).optBoolean("adreno"))
                    throw new IOException("Adreno only");
                File dir=new File(root(c),id);
                DriverPackage pkg=new DriverPackage(dir,Build.VERSION.SDK_INT);
                if (!DriverPackage.digest(dir).equals(id)) throw new IOException("Driver changed");
                long handle=NativeBridge.nativeOpenDriver(c.getApplicationInfo().nativeLibraryDir,
                        dir.getAbsolutePath()+"/",pkg.library);
                activeId=id;
                return handle;
            } catch(Exception e) {
                select(c,"");
                write(state(c,"error"),"Turnip → System Vulkan · "+e.getMessage());
                state(c,"pending").delete();
                Log.w("ZeroParades","Using system driver",e);
            }
        }
        return NativeBridge.nativeOpenDriver(null,null,null);
    }

    static void markPresented(Context c,String mode) {
        if (mode.isEmpty() || mode.equals(lastMode)) return;
        try {
            write(state(c,"last"),NativeBridge.nativeActiveDriver()+" · "+mode);
            Files.deleteIfExists(state(c,"pending").toPath());
            lastMode=mode;
        } catch(IOException e) {Log.w("ZeroParades","Driver status",e);}
    }

    static void startupError(Context c,String why) {
        try {
            if (!activeId.isEmpty() && activeId.equals(selected(c))) select(c,"");
            write(state(c,"error"),(activeId.isEmpty()?"":"Turnip → System Vulkan · ")+why);
            state(c,"pending").delete();
        } catch(Exception e) {Log.w("ZeroParades","Startup error",e);}
    }

    static String lastRun(Context c) {
        String s=read(state(c,"last"));
        return s.isEmpty()?"—":s;
    }
    static String pipelineDir(Context c) throws IOException {
        File dir=activeId.isEmpty()?c.getCacheDir():new File(c.getCacheDir(),"vk-"+activeId);
        Files.createDirectories(dir.toPath());
        return dir.getAbsolutePath();
    }
    private static List<File> caches(Context c) {
        List<File> files=new ArrayList<>();
        files.add(new File(c.getCacheDir(),"pipelines-v1.bin"));
        File[] dirs=c.getCacheDir().listFiles();
        if (dirs!=null) for(File dir:dirs) if(dir.getName().matches("vk-[a-f0-9]{64}"))
            files.add(new File(dir,"pipelines-v1.bin"));
        return files;
    }
    static long cacheBytes(Context c) {
        long sum=0;
        for(File f:caches(c)) sum+=f.length();
        return sum;
    }
    static void clearCache(Context c) throws IOException {
        if (running(c)) throw new IOException("Close the game first");
        for(File f:caches(c)) Files.deleteIfExists(f.toPath());
    }
}

