package ch.zp.port;

import java.io.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.zip.*;
import org.json.JSONObject;

/** Extract only flat ADPKG data into a fresh private staging directory. */
final class DriverPackage {
    final String name, version, library;
    static final int CAP = 256 << 20;
    DriverPackage(File dir, int api) throws Exception {
        File meta = new File(dir,"meta.json");
        if (!meta.isFile() || meta.length() > 65536) throw new IOException("Invalid meta.json");
        JSONObject data = new JSONObject(new String(Files.readAllBytes(meta.toPath()), StandardCharsets.UTF_8));
        name = data.getString("name").trim();
        version = data.getString("driverVersion").trim();
        library = data.getString("libraryName");
        if (data.getInt("schemaVersion") != 1 || !"Mesa".equalsIgnoreCase(data.getString("vendor"))
                || name.isEmpty() || version.isEmpty() || name.length()>150 || version.length()>150
                || !isLib(library) || !new File(dir,library).isFile())
            throw new IOException("Expected a Mesa Turnip ADPKG v1");
        if (data.getInt("minApi") > api) throw new IOException("Android API " + data.getInt("minApi") + "+");
    }

    private static boolean isLib(String name) {
        return name.matches("[A-Za-z0-9_][A-Za-z0-9_.+-]{0,180}\\.so");
    }

    static void validateElf(File file, int page) throws IOException {
        try (RandomAccessFile in = new RandomAccessFile(file,"r")) {
            byte[] buf = new byte[64];
            in.readFully(buf);
            ByteBuffer b = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
            if (b.getInt(0)!=0x464c457f || buf[4]!=2 || buf[5]!=1 || b.getShort(16)!=3
                    || b.getShort(18)!=183 || b.getShort(54)!=56)
                throw new IOException("Expected ARM64 ELF .so");
            long offset = b.getLong(32);
            int count = Short.toUnsignedInt(b.getShort(56));
            if (offset<64 || count>512 || offset>in.length()-count*56L)
                throw new IOException("Invalid ELF headers");
            boolean executable = false;
            in.seek(offset);
            for (int i=0; i<count; i++) {
                in.readFully(buf,0,56);
                if (b.getInt(0)!=1) continue;
                long start=b.getLong(8), size=b.getLong(32);
                if (start<0 || size<0 || size>b.getLong(40) || start>in.length()-size ||
                        b.getLong(48)<page || (start-b.getLong(16))%page!=0)
                    throw new IOException("Invalid ELF segment / "+page+" B");
                executable |= (b.getInt(4)&1)!=0;
            }
            if (!executable) throw new IOException("No executable ELF segment");
        }
    }

    static void extract(InputStream source, File dir, int api, int page) throws Exception {
        Set<String> names=new HashSet<>();
        long remaining=CAP;
        byte[] buffer=new byte[32768];
        try (ZipInputStream zip=new ZipInputStream(new BufferedInputStream(source))) {
            for (ZipEntry item; (item=zip.getNextEntry())!=null;) {
                String name=item.getName();
                boolean meta=name.equals("meta.json");
                if (!names.add(name) || names.size()>32 || (!meta && !isLib(name)) || item.isDirectory())
                    throw new IOException("Invalid ADPKG entry");
                File target=new File(dir,name);
                try (FileOutputStream out=new FileOutputStream(target)) {
                    if (!target.setReadOnly()) throw new IOException("Cannot protect file");
                    int size=0;
                    for (int n;(n=zip.read(buffer))!=-1;) {
                        remaining-=n;
                        size+=n;
                        if (remaining<0 || (meta && size>65536)) throw new IOException("ADPKG size limit");
                        out.write(buffer,0,n);
                    }
                }
                if (!meta) validateElf(target,page);
            }
        }
        new DriverPackage(dir,api);
    }

    static String digest(File dir) throws Exception {
        MessageDigest sha=MessageDigest.getInstance("SHA-256");
        File[] files=dir.listFiles();
        if (files==null) throw new IOException("Driver not found");
        Arrays.sort(files);
        byte[] buf=new byte[65536];
        for (File file:files) {
            sha.update(file.getName().getBytes(StandardCharsets.UTF_8));
            sha.update(ByteBuffer.allocate(8).putLong(file.length()).array());
            try(InputStream in=new FileInputStream(file)) {
                for (int n;(n=in.read(buf))!=-1;) sha.update(buf,0,n);
            }
        }
        StringBuilder id=new StringBuilder();
        for(byte v:sha.digest()) id.append(Integer.toHexString(256+(v&255)).substring(1));
        return id.toString();
    }
}

