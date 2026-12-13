package ch.zp.port;
import java.io.*;
import java.nio.file.*;
public class TestWorld {
    public static void main(String[] args) throws Exception {
        File root = Files.createTempDirectory(Paths.get("out"),"world-test-").toFile();
        WorldFiles.Source source = n -> new FileInputStream(new File("out/world",n));
        try {
            for(int mode : new int[]{2,1}) {
                WorldFiles.prepare(source,new File(args[0]),root,mode,System.out::println);
                WorldFiles.prepare(source,new File(args[0]),root,mode,s->{throw new AssertionError(s);});
            }
            Process check = new ProcessBuilder("node","tools/verify-world.cjs",args[0],root.getPath()).inheritIO().start();
            if(check.waitFor()!=0) throw new AssertionError("bundle validation");
        } finally {
            try (java.util.stream.Stream<Path> paths=Files.walk(root.toPath())) {
                for(Path p:paths.sorted(java.util.Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(p);
            }
        }
    }
}