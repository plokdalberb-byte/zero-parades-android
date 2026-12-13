package ch.zp.port;

import java.util.Collections;
import java.util.Map;

/** Host regression coverage for previous launcher versions and new options. Run with java -ea. */
public final class TestGraphicsPrefs {
    public static void main(String[] args) {
        GraphicsPrefs first = new GraphicsPrefs(Collections.emptyMap());
        assert first.profile()==1 && first.width(2712,1220)==1200;
        assert first.present==0 && first.workers==3 && first.fps==30 && first.pinCores;
        GraphicsPrefs eas = new GraphicsPrefs(Map.of("pin_cores_v10",false));
        assert !eas.pinCores && eas.profile()==4;
        eas.preset(2);
        assert eas.height==540 && eas.fps==40 && eas.world==3 && eas.workers==3 && !eas.high && eas.pinCores && eas.profile()==2;
        eas.preset(1);
        assert eas.pinCores && eas.profile()==1;
        GraphicsPrefs classic = new GraphicsPrefs(Map.of("scale_idx_v2",3,"low_vram_v1",false,
                "cap_30",false,"world_mode_v6",1,"prefer_fifo_v1",true));
        assert classic.height==720 && classic.width(2400,1080)==1280;
        assert classic.high && classic.world==1 && classic.fps==0 && classic.present==2;
        GraphicsPrefs turbo = new GraphicsPrefs(Map.of("scale_idx_v2",2,"fps_limit_v8",24,
                "turbo_characters",true,"prefer_fifo_v1",false));
        assert turbo.height==900 && turbo.mode()==4 && turbo.fps==24 && turbo.present==1;
        for (int cap:GraphicsPrefs.FPS) {
            GraphicsPrefs current = new GraphicsPrefs(Map.of("scale_idx_v2",3,"height_v9",1080,
                    "classic_v9",false,"fps_limit_v8",cap));
            assert current.fps==cap && current.height==1080 && current.width(2400,1080)==2400;
        }
        GraphicsPrefs invalid = new GraphicsPrefs(Map.of("world_mode_v6",-1,
                "workers_v9",123,"fps_limit_v8",90,"present_v9",20,"height_v9",-1));
        assert invalid.profile()==1;
        assert GraphicsPrefs.recoveredMode(3,4)==4 && GraphicsPrefs.recoveredMode(3,2)==2;
        assert GraphicsPrefs.recoveredMode(1,2)==1 && GraphicsPrefs.recoveredMode(3,99)==3;
        for (int p=0; p<4; p++) {
            classic.preset(p);
            assert classic.profile()==p;
        }
        System.out.println("Launcher migration, profiles, frame limits and recovery OK");
    }
}
