package ch.zp.port;

import java.io.File;
import java.nio.file.*;
import java.util.*;

public final class TestGameFolders {
    public static void main(String[] args) throws Exception {
        Path tmp=Files.createTempDirectory("zp-obb-test");
        try {
            File game=tmp.resolve("game").toFile();
            File obb=tmp.resolve("Android/obb/ch.zp.port").toFile();
            File secondary=tmp.resolve("card/Android/obb/ch.zp.port").toFile();
            File nested=new File(secondary,"Zero Parades");
            File missing=tmp.resolve("ZeroParades").toFile();
            List<File> roots=GameFolders.roots(tmp.toFile(),new File[]{obb,null,secondary,obb},missing);
            assert roots.equals(Arrays.asList(game,obb,secondary,missing));
            assert GameFolders.choose(roots,"").equals(game);
            Files.createDirectories(nested.toPath());
            assert Arrays.equals(GameFolders.children(secondary),new File[]{nested});
            for (File folder:new File[]{obb,game,nested}) {
                Files.createDirectories(folder.toPath().resolve("ZeroParades_Data"));
                for (String name:GameFolders.REQUIRED)
                    if (!name.endsWith("_Data")) Files.write(folder.toPath().resolve(name),new byte[]{1});
                assert GameFolders.check(folder)==31;
                if (folder.equals(obb)) assert GameFolders.choose(roots,"").equals(obb);
            }
            assert GameFolders.choose(roots,"").equals(game);
            assert GameFolders.choose(roots,nested.getPath()).equals(nested);
            assert GameFolders.choose(roots,missing.getPath()).equals(missing);
            Files.write(nested.toPath().resolve("ZeroParades.exe"),new byte[0]);
            assert GameFolders.check(GameFolders.choose(roots,nested.getPath()))==30;

            // System explorer document-tree ID resolution & parent auto-descent tests
            File primary = tmp.toFile();
            File sdHint = new File("/storage/1A2B-3C4D/Android/obb/ch.zp.port");
            assert GameFolders.resolveDocumentTreeId("primary:Android/obb/ch.zp.port", primary, new File[]{sdHint}).equals(obb);
            assert GameFolders.resolveDocumentTreeId("primary:", primary, null).equals(primary);
            assert GameFolders.resolveDocumentTreeId("home:ZeroParades", primary, null).equals(new File(new File(primary, "Documents"), "ZeroParades"));
            assert GameFolders.resolveDocumentTreeId("raw:/storage/emulated/0/Games/ZP", primary, null).equals(new File("/storage/emulated/0/Games/ZP"));
            assert GameFolders.resolveDocumentTreeId("1A2B-3C4D:ZeroParades", primary, new File[]{sdHint}).equals(new File("/storage/1A2B-3C4D", "ZeroParades"));
            assert GameFolders.resolveDocumentTreeId("primary:../escape", primary, null) == null;
            assert GameFolders.resolvePickedFolder(obb.getParentFile()).equals(obb);
            assert GameFolders.isAppScopedPath(obb, tmp.resolve("data").toFile(), new File[]{obb});
            assert !GameFolders.isAppScopedPath(missing, tmp.resolve("data").toFile(), new File[]{obb});

            System.out.println("OK: auto, OBB, secondary storage, subfolder, document-tree picker, app-scoped check");
        } finally {
            try (java.util.stream.Stream<Path> files=Files.walk(tmp)) {
                for (Path p:files.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(p);
            }
        }
    }
}
