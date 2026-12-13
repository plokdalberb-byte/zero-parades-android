package ch.zp.port;

import java.io.File;
import java.io.IOException;
import java.util.*;

/** Resolves local filesystem paths for the native runtime, including folders chosen via Android's document tree picker. */
final class GameFolders {
    static final String[] REQUIRED = {"ZeroParades.exe", "UnityPlayer.dll", "GameAssembly.dll", "baselib.dll", "ZeroParades_Data"};
    static final String KEY = "game_folder_v9";

    static List<File> roots(File external, File[] obb, File legacy) {
        Set<File> result = new LinkedHashSet<>();
        if (external!=null) result.add(new File(external,"game"));
        for (File root:obb) if (root!=null) result.add(root);
        result.add(legacy);
        return new ArrayList<>(result);
    }

    static int check(File f) {
        if (f==null) return 0;
        int bits=0;
        for (int i=0;i<REQUIRED.length;i++) {
            File item = new File(f,REQUIRED[i]);
            if (i==REQUIRED.length-1 ? item.isDirectory() : item.isFile() && item.length()>0) bits |= 1<<i;
        }
        return bits;
    }

    static File choose(List<File> roots, String selected) {
        // Keep the user's choice even if a removable volume is temporarily unavailable.
        if (!selected.isEmpty()) return new File(selected);
        File best=roots.get(0);
        int score=-1;
        for (File root:roots) {
            int n=Integer.bitCount(check(root));
            if (n>score) { best=root; score=n; }
            if (n==REQUIRED.length) break;
        }
        return best;
    }

    static File[] children(File dir) throws IOException {
        File[] entries=dir.listFiles(f -> f.isDirectory() && !f.isHidden());
        if (entries==null) return new File[0];
        File parent=dir.getCanonicalFile();
        List<File> visible=new ArrayList<>();
        for (File f:entries) {
            if (f.getCanonicalFile().equals(new File(parent,f.getName()))) visible.add(f);
        }
        visible.sort(Comparator.comparing(File::getName,String.CASE_INSENSITIVE_ORDER));
        return visible.toArray(new File[0]);
    }

    /** Converts an Android ExternalStorageProvider tree document ID (e.g. "primary:Android/obb/ch.zp.port") into a POSIX File. */
    static File resolveDocumentTreeId(String treeDocId, File primaryStorage, File[] volumeHints) {
        if (treeDocId == null) return null;
        String id = treeDocId.trim();
        if (id.isEmpty()) return null;
        if (id.startsWith("raw:")) {
            String raw = id.substring(4);
            return raw.isEmpty() ? null : new File(raw);
        }
        int colon = id.indexOf(':');
        String vol = colon >= 0 ? id.substring(0, colon) : id;
        String rel = colon >= 0 ? id.substring(colon + 1) : "";
        while (rel.startsWith("/")) rel = rel.substring(1);
        if (!rel.isEmpty()) {
            for (String seg : rel.split("/")) {
                if ("..".equals(seg)) return null;
            }
        }
        File base = null;
        if ("primary".equalsIgnoreCase(vol)) {
            base = primaryStorage;
        } else if ("home".equalsIgnoreCase(vol)) {
            base = primaryStorage == null ? null : new File(primaryStorage, "Documents");
        } else if (!vol.isEmpty() && !vol.contains("/") && !vol.contains("\\")) {
            if (volumeHints != null) {
                String needle = "/" + vol + "/";
                String suffix = "/" + vol;
                for (File hint : volumeHints) {
                    if (hint == null) continue;
                    String p = hint.getPath().replace('\\', '/');
                    int idx = p.indexOf(needle);
                    if (idx >= 0) {
                        base = new File(p.substring(0, idx + suffix.length()));
                        break;
                    }
                    if (p.endsWith(suffix)) {
                        base = new File(p);
                        break;
                    }
                }
            }
            if (base == null) {
                base = new File("/storage/" + vol);
            }
        }
        if (base == null) return null;
        return rel.isEmpty() ? base : new File(base, rel);
    }

    /** If the user selected a parent directory (e.g. Android/obb), auto-descend into ch.zp.port or game when it holds the game files. */
    static File resolvePickedFolder(File picked) {
        if (picked == null) return null;
        int full = (1 << REQUIRED.length) - 1;
        int baseCount = Integer.bitCount(check(picked));
        if (baseCount == REQUIRED.length) return picked;
        File best = picked;
        int bestCount = baseCount;
        for (String subName : new String[]{"ch.zp.port", "game"}) {
            File sub = new File(picked, subName);
            if (sub.isDirectory()) {
                int c = Integer.bitCount(check(sub));
                if (c > bestCount) {
                    best = sub;
                    bestCount = c;
                    if (check(sub) == full) break;
                }
            }
        }
        return best;
    }

    /** Returns true when target lies inside the app's own Android/data or Android/obb directories (no All Files permission required). */
    static boolean isAppScopedPath(File target, File externalFiles, File[] obbDirs) {
        if (target == null) return false;
        String t = normalizePath(target);
        if (externalFiles != null && isSameOrChild(t, normalizePath(externalFiles))) return true;
        if (obbDirs != null) {
            for (File obb : obbDirs) {
                if (obb != null && isSameOrChild(t, normalizePath(obb))) return true;
            }
        }
        return false;
    }

    private static String normalizePath(File f) {
        try {
            return f.getCanonicalPath().replace('\\', '/');
        } catch (IOException e) {
            return f.getAbsolutePath().replace('\\', '/');
        }
    }

    private static boolean isSameOrChild(String path, String root) {
        if (root.endsWith("/") && root.length() > 1) root = root.substring(0, root.length() - 1);
        return path.equals(root) || path.startsWith(root + "/");
    }
}
