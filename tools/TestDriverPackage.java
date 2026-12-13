package ch.zp.port;
import java.io.*;
import java.nio.file.*;
import java.util.zip.*;

/** Host checks with an ARM64 ELF fixture. No driver is executed. */
public class TestDriverPackage {
    static String meta = "{\"name\":\"Turnip\",\"vendor\":\"Mesa\",\"schemaVersion\":1,"
            +"\"minApi\":31,\"driverVersion\":\"test\",\"libraryName\":\"test.so\"}";
    static void run(String json, String filename, byte[] so, boolean valid) throws Exception {
        File dir=Files.createTempDirectory(Paths.get("android/build"),"test-driver").toFile();
        ByteArrayOutputStream data=new ByteArrayOutputStream();
        try(ZipOutputStream zip=new ZipOutputStream(data)) {
            zip.putNextEntry(new ZipEntry("meta.json"));
            zip.write(json.getBytes("UTF-8"));
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry(filename));
            zip.write(so);
            zip.closeEntry();
        }
        try {
            DriverPackage.extract(new ByteArrayInputStream(data.toByteArray()),dir,35,16384);
            if (!valid || DriverPackage.digest(dir).length()!=64) throw new AssertionError(filename);
        } catch (IOException expected) {
            if (valid) throw expected;
        } finally {
            for(File f:dir.listFiles()) {f.setWritable(true); Files.delete(f.toPath());}
            Files.delete(dir.toPath());
        }
    }

    public static void main(String[] args) throws Exception {
        byte[] elf=Files.readAllBytes(Paths.get("android/build/native/libs/libmain_hook.so"));
        run(meta,"test.so",elf,true);
        run(meta.replace("31","36"),"test.so",elf,false);
        run(meta.replace("Mesa","unsupported"),"test.so",elf,false);
        run(meta,"missing.so",elf,false);
        run(meta,"../test.so",elf,false);
        run(meta,"test.so",new byte[62],false);
        elf[18]=62;
        run(meta,"test.so",elf,false);
        System.out.println("7 driver package checks passed");
        for (String archive:args) {
            File dir=Files.createTempDirectory(Paths.get("android/build"),"test-real").toFile();
            try (InputStream input=Files.newInputStream(Paths.get(archive))) {
                DriverPackage.extract(input,dir,33,4096);
                DriverPackage driver=new DriverPackage(dir,33);
                System.out.println("Imported "+driver.name+" / "+driver.library+" / "+DriverPackage.digest(dir));
                try {
                    DriverPackage.validateElf(new File(dir,driver.library),16384);
                    System.out.println("16K alignment OK");
                } catch (IOException e) { System.out.println("4K only: "+e); }
            } finally {
                for (File f:dir.listFiles()) {f.setWritable(true); Files.delete(f.toPath());}
                Files.delete(dir.toPath());
            }
        }
    }
}

