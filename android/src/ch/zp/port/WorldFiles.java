package ch.zp.port;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.function.Consumer;

// Only the signed manifest selects files. Never open original bundles for writing.
final class WorldFiles {
    interface Source { InputStream open(String path) throws IOException; }
    private static final String DIR = "ZeroParades_Data/StreamingAssets/aa/StandaloneWindows64";
    private static final long RESERVE = 256L << 20;

    private static byte[] hash(File file, byte[] buf) throws Exception {
        MessageDigest h = MessageDigest.getInstance("SHA-256");
        try (InputStream input = new FileInputStream(file)) {
            int n;
            while ((n = input.read(buf)) > 0) h.update(buf, 0, n);
        }
        return h.digest();
    }

    private static String hex(byte[] data) {
        StringBuilder s = new StringBuilder();
        for (byte b : data) s.append(Integer.toHexString((b & 255) + 256).substring(1));
        return s.toString();
    }

    private static String stamp(File source, File target, String digest) {
        return digest + "/" + source.length() + "/" + source.lastModified() + "/" + target.lastModified();
    }

    private static void build(Source assets, String[] row, File source, File target, byte[] buf)
            throws Exception {
        File tmp = new File(target.getPath() + ".part");
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(assets.open(row[1])))) {
            byte[] expected = new byte[32];
            if (in.readLong() != 0x5a5044454c544131L) throw new IOException("Unknown bundle patch");
            in.readFully(expected);
            long length = in.readInt();
            int left = in.readInt();
            if (length != source.length() || left != Integer.parseInt(row[2])
                    || !MessageDigest.isEqual(expected, hash(source, buf)))
                throw new IOException("Game data differs for " + row[0]);
            MessageDigest h = MessageDigest.getInstance("SHA-256");
            try (RandomAccessFile src = new RandomAccessFile(source, "r");
                 OutputStream out = new BufferedOutputStream(new FileOutputStream(tmp))) {
                while (left > 0) {
                    int off = in.readInt(), count = in.readInt();
                    if (count < 1 || count > left || off < 0 || (off != 0 && (long)off + count > length))
                        throw new IOException("Bad patch extent");
                    left -= count;
                    if (off != 0) src.seek(off);
                    while (count > 0) {
                        int n = Math.min(count, buf.length);
                        if (off == 0) in.readFully(buf, 0, n);
                        else src.readFully(buf, 0, n);
                        h.update(buf, 0, n);
                        out.write(buf, 0, n);
                        count -= n;
                    }
                }
            }
            in.readFully(expected);
            if (in.read() != -1 || !hex(expected).equals(row[3]) || !MessageDigest.isEqual(expected, h.digest()))
                throw new IOException("Bad world checksum");
            Files.move(tmp.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } finally {
            tmp.delete();
        }
    }

    static boolean turboReady(Source assets, File game, File files, int mode) {
        File root = new File(files, "world-v6");
        String choice = mode == 3 ? "contact" : "characters";
        try (BufferedReader r = new BufferedReader(new InputStreamReader(
                assets.open("turbo.txt"), StandardCharsets.US_ASCII))) {
            // Receipt is written last by the PC installer after hashing both sides.
            File receipt = new File(root, "verified.txt");
            if (!receipt.isFile() || receipt.length() > 8192) return false;
            java.util.List<String> verified = Files.readAllLines(receipt.toPath(), StandardCharsets.US_ASCII);
            int count = 0;
            for (String line; (line = r.readLine()) != null;) {
                String[] row = line.split(" ");
                if (!row[0].equals("base") && !row[0].equals(choice)) continue;
                File output = new File(new File(root, row[0]), row[1]);
                File original = new File(new File(game, DIR), row[1]);
                if (!verified.contains(line) || original.length() != Long.parseLong(row[2])
                        || output.length() != Long.parseLong(row[4])) return false;
                File marker = new File(output.getPath() + ".ok");
                if (marker.length() != 64 || !row[5].equals(new String(
                        Files.readAllBytes(marker.toPath()), StandardCharsets.US_ASCII))) return false;
                count++;
            }
            return count == 10;
        } catch (IOException e) {
            return false;
        }
    }

    static void prepare(Source assets, File game, File cache, int mode, Consumer<String> progress)
            throws Exception {
        String group = mode == 2 ? "performance" : "mobile";
        File root = new File(cache, "world-v5");
        ArrayList<String[]> rows = new ArrayList<>();
        HashSet<String> names = new HashSet<>();
        long required = RESERVE;
        try (BufferedReader r = new BufferedReader(new InputStreamReader(
                assets.open("manifest.txt"), StandardCharsets.US_ASCII))) {
            for (String line; (line = r.readLine()) != null;) {
                String[] row = line.split(" ");
                if (row.length != 4 || !row[0].matches("[0-9a-f]{32}\\.bundle"))
                    throw new IOException("Invalid world manifest");
                if (!row[1].equals(group + "-" + row[0] + ".delta")
                        && !row[1].equals("common-" + row[0] + ".delta")) continue;
                if (!names.add(row[0])) throw new IOException("Duplicate bundle");
                File dir = new File(root, row[1].split("-")[0]);
                if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("World directory");
                File file = new File(dir, row[0]);
                File src = new File(new File(game, DIR), row[0]);
                if (!src.isFile()) throw new IOException("Missing " + row[0]);
                File marker = new File(dir, row[0] + ".ok");
                if (file.length() == Integer.parseInt(row[2]) && marker.isFile()
                        && stamp(src, file, row[3]).equals(new String(Files.readAllBytes(marker.toPath()),
                                StandardCharsets.US_ASCII))) continue;
                required += Integer.parseInt(row[2]);
                rows.add(row);
            }
        }
        if (names.size() != 10) throw new IOException("Incomplete world pack");
        if (rows.isEmpty()) return;
        if (root.getUsableSpace() < required) throw new IOException("Insufficient space for world cache");
        byte[] buffer = new byte[128 * 1024];
        int i = 0;
        for (String[] row : rows) {
            progress.accept("Preparing " + group + "  " + (++i) + "/" + rows.size());
            File dir = new File(root, row[1].split("-")[0]);
            File src = new File(new File(game, DIR), row[0]);
            File file = new File(dir, row[0]);
            build(assets, row, src, file, buffer);
            Files.write(new File(dir, row[0] + ".ok").toPath(),
                    stamp(src, file, row[3]).getBytes(StandardCharsets.US_ASCII));
        }
    }
}
