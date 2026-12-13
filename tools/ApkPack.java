import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

/**
 * Deterministic APK ZIP packager with true ZIP STORE (method=0) support.
 * Avoids the .NET Framework 4.8 PowerShell 5.1 bug where CompressionLevel.NoCompression
 * emits DEFLATE (method=8), which breaks Android AssetManager.openFd().
 *
 * Usage: java tools/ApkPack.java <base.apk> <out.apk> <mode>|<entryName>|<srcPath> ...
 *   mode: store | deflate | fast
 */
public class ApkPack {
    private static long crc32(Path path) throws IOException {
        CRC32 crc = new CRC32();
        byte[] buf = new byte[1024 * 1024];
        try (InputStream in = Files.newInputStream(path)) {
            int n;
            while ((n = in.read(buf)) > 0) {
                crc.update(buf, 0, n);
            }
        }
        return crc.getValue();
    }

    private static void copy(InputStream in, OutputStream out, byte[] buf) throws IOException {
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: ApkPack <base.apk> <out.apk> [store|deflate|fast|entry|path ...]");
            System.exit(2);
        }
        Path baseApk = Paths.get(args[0]);
        Path outApk = Paths.get(args[1]);
        List<String> mustBeStored = new ArrayList<>();
        Set<String> overrides = new HashSet<>();

        record Spec(String mode, String entry, Path src) {}
        List<Spec> specs = new ArrayList<>();
        for (int i = 2; i < args.length; i++) {
            String[] parts = args[i].split("\\|", 3);
            if (parts.length != 3) {
                throw new IllegalArgumentException("Invalid spec: " + args[i]);
            }
            Path src = Paths.get(parts[2]);
            if (!Files.isRegularFile(src)) {
                throw new FileNotFoundException("Missing input file: " + src);
            }
            specs.add(new Spec(parts[0], parts[1], src));
            overrides.add(parts[1]);
            if ("store".equals(parts[0])) {
                mustBeStored.add(parts[1]);
            }
        }

        byte[] buf = new byte[1024 * 1024];
        try (ZipFile base = new ZipFile(baseApk.toFile());
             ZipOutputStream zos = new ZipOutputStream(new BufferedOutputStream(Files.newOutputStream(outApk), 1024 * 1024))) {

            // 1. Copy base.apk entries preserving STORED (e.g. resources.arsc) vs DEFLATED.
            Enumeration<? extends ZipEntry> entries = base.entries();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                if (overrides.contains(e.getName())) {
                    continue;
                }
                ZipEntry out = new ZipEntry(e.getName());
                out.setTime(e.getTime());
                if (e.getMethod() == ZipEntry.STORED) {
                    out.setMethod(ZipEntry.STORED);
                    out.setSize(e.getSize());
                    out.setCompressedSize(e.getSize());
                    out.setCrc(e.getCrc());
                    if ("resources.arsc".equals(e.getName())) {
                        mustBeStored.add(e.getName());
                    }
                } else {
                    zos.setLevel(Deflater.DEFAULT_COMPRESSION);
                    out.setMethod(ZipEntry.DEFLATED);
                }
                zos.putNextEntry(out);
                try (InputStream in = base.getInputStream(e)) {
                    copy(in, zos, buf);
                }
                zos.closeEntry();
            }

            // 2. Append staged entries with exact requested compression method.
            for (Spec s : specs) {
                ZipEntry out = new ZipEntry(s.entry());
                out.setTime(Files.getLastModifiedTime(s.src()).toMillis());
                if ("store".equals(s.mode())) {
                    long size = Files.size(s.src());
                    long crc = crc32(s.src());
                    out.setMethod(ZipEntry.STORED);
                    out.setSize(size);
                    out.setCompressedSize(size);
                    out.setCrc(crc);
                } else if ("fast".equals(s.mode())) {
                    zos.setLevel(Deflater.BEST_SPEED);
                    out.setMethod(ZipEntry.DEFLATED);
                } else if ("deflate".equals(s.mode())) {
                    zos.setLevel(Deflater.DEFAULT_COMPRESSION);
                    out.setMethod(ZipEntry.DEFLATED);
                } else {
                    throw new IllegalArgumentException("Unknown mode: " + s.mode());
                }
                zos.putNextEntry(out);
                try (InputStream in = Files.newInputStream(s.src())) {
                    copy(in, zos, buf);
                }
                zos.closeEntry();
            }
        }

        // 3. Hard verification gate: guarantee every STORED asset has method=0 and comp==size.
        try (ZipFile verify = new ZipFile(outApk.toFile())) {
            for (String name : mustBeStored) {
                ZipEntry e = verify.getEntry(name);
                if (e == null) {
                    throw new IllegalStateException("Missing required STORED entry: " + name);
                }
                if (e.getMethod() != ZipEntry.STORED || e.getCompressedSize() != e.getSize()) {
                    throw new IllegalStateException(
                        "Entry " + name + " is NOT true ZIP STORE! method=" + e.getMethod()
                        + " size=" + e.getSize() + " comp=" + e.getCompressedSize());
                }
            }
        }
        System.out.println("ApkPack: verified " + mustBeStored.size() + " true ZIP STORE entries in " + outApk);
    }
}
