package ch.zp.port;

import android.content.Context;
import android.graphics.*;
import android.graphics.drawable.Drawable;
import android.view.View;

/** Cover art kept at its original aspect ratio, with the eye and title in frame. */
final class Dossier extends View {
    static final int PAPER = 0xfff8efdd, INK = 0xff131112, MUTED = 0xffc2b9ae;
    static final int YELLOW = 0xffffc442, RED = 0xfff0443a;
    private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.FILTER_BITMAP_FLAG);
    private final Bitmap cover;
    private final float d;
    boolean subpage;
    int margin, footer;

    Dossier(Context context) {
        super(context);
        cover = BitmapFactory.decodeResource(getResources(), R.drawable.poster);
        d = getResources().getDisplayMetrics().density;
    }

    @Override protected void onDraw(Canvas c) {
        float w = getWidth(), h = getHeight() - footer;
        c.drawColor(INK);
        float edge = w * (subpage ? .28f : .52f);
        float artWidth = Math.min(edge, h * .84f);
        float start = Math.max(0, margin + (edge - margin - artWidth) * .34f);
        // Darkened full-bleed colour wash under the uncropped portrait.
        p.setAlpha(70);
        c.drawBitmap(cover, null, new RectF(-edge * .15f, -h * .3f, edge * 1.13f, h * 1.55f), p);
        p.setAlpha(255);
        c.drawBitmap(cover, null, new RectF(start, 0, start + artWidth, artWidth * 1.5f), p);
        float right = start + artWidth;
        if (start > d) {
            p.setShader(new LinearGradient(0, 0, start + artWidth*.13f, 0,
                    new int[]{INK, 0xf0131112, 0x00131112}, new float[]{0,.68f,1}, Shader.TileMode.CLAMP));
            c.drawRect(0, 0, start + artWidth*.13f, h, p);
        }
        p.setShader(new LinearGradient(right - artWidth*.12f, 0, right, 0,
                0x00131112, INK, Shader.TileMode.CLAMP));
        c.drawRect(right - artWidth*.12f, 0, w, h, p);
        p.setShader(new LinearGradient(0, Math.min(h, artWidth*1.5f)*.90f, 0, Math.min(h, artWidth*1.5f),
                0x00131112, INK, Shader.TileMode.CLAMP));
        c.drawRect(0, 0, w, h, p);
        p.setShader(null);
        if (subpage) { p.setColor(0x89131112); c.drawRect(0,0,w,h,p); }
        p.setStrokeWidth(d);
        p.setColor(0x16f7e9cc);
        for (int i=0; i<14; i++) c.drawLine(w-(73-i*5)*d,0,w,(73-i*5)*d,p);
        p.setColor(RED);
        c.drawLine(w-87*d,0,w,87*d,p);
        c.drawLine(w-93*d,0,w,93*d,p);
        p.setColor(INK);
        c.drawRect(0,h,w,getHeight(),p);
        p.setColor(0x43f8efdd);
        c.drawLine(0,h,w,h,p);
        p.setColor(RED);
        c.drawRect(0,h,w*.14f,h+2*d,p);
    }

    /** A single stroke alphabet shared by the five menu entries. */
    static final class Mark extends Drawable {
        private final Path path = new Path();
        private final Paint stroke = new Paint(Paint.ANTI_ALIAS_FLAG);
        Mark(int item, int size) {
            setBounds(0,0,size,size);
            stroke.setStyle(Paint.Style.STROKE);
            stroke.setStrokeWidth(1.7f);
            stroke.setStrokeJoin(Paint.Join.ROUND);
            stroke.setStrokeCap(Paint.Cap.ROUND);
            stroke.setColor(PAPER);
            switch (item) {
                case 1:
                    path.addRect(2,4,22,17,Path.Direction.CW);
                    line(12,17,12,21); line(7,21,17,21);
                    line(5,14,9,10); line(9,10,12,13); line(12,13,16,9);
                    break;
                case 2:
                    path.addRect(5,5,19,19,Path.Direction.CW);
                    path.addRect(9,9,15,15,Path.Direction.CW);
                    for (int i=8;i<=16;i+=4) {
                        line(i,2,i,5); line(i,19,i,22); line(2,i,5,i); line(19,i,22,i);
                    }
                    break;
                case 3:
                    path.moveTo(2,5); path.lineTo(9,5); path.lineTo(12,8); path.lineTo(22,8);
                    path.lineTo(22,20); path.lineTo(2,20); path.close();
                    line(2,11,22,11);
                    break;
                case 4:
                    path.moveTo(1,13); path.lineTo(6,13); path.lineTo(9,4); path.lineTo(13,20);
                    path.lineTo(16,10); path.lineTo(18,13); path.lineTo(23,13);
                    break;
                case 5:
                    for (int y=5; y<=19; y+=7) {
                        int x=y==12?15:9;
                        line(2,y,x-2,y); line(x+2,y,22,y);
                        path.addCircle(x,y,2,Path.Direction.CW);
                    }
                    break;
            }
        }
        private void line(int x,int y,int u,int v) { path.moveTo(x,y); path.lineTo(u,v); }
        @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
        @Override public void setAlpha(int alpha) { stroke.setAlpha(alpha); }
        @Override public void setColorFilter(ColorFilter filter) { stroke.setColorFilter(filter); }
        @Override public void draw(Canvas c) {
            Rect b=getBounds();
            c.save();
            c.translate(b.left,b.top);
            c.scale(b.width()/24f,b.height()/24f);
            c.drawPath(path,stroke);
            c.restore();
        }
    }

    static final class Strip extends Drawable {
        private final boolean play;
        private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path path = new Path();
        Strip(boolean play) { this.play = play; }
        @Override public boolean isStateful() { return true; }
        @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
        @Override public void setAlpha(int alpha) {}
        @Override public void setColorFilter(ColorFilter filter) {}
        @Override protected boolean onStateChange(int[] states) { invalidateSelf(); return true; }
        @Override public void draw(Canvas c) {
            boolean focus = false, down = false;
            for (int state : getState()) {
                focus |= state == android.R.attr.state_focused || state == android.R.attr.state_hovered;
                down |= state == android.R.attr.state_pressed;
            }
            Rect b = getBounds();
            float slant = Math.min(b.width()*.055f, b.height()*.22f);
            path.rewind();
            path.moveTo(b.left+slant,b.top); path.lineTo(b.right,b.top);
            path.lineTo(b.right-slant,b.bottom); path.lineTo(b.left,b.bottom); path.close();
            if (play || focus || down) {
                p.setColor(play ? (down ? 0xffed9222 : focus ? 0xffffde81 : YELLOW)
                        : down ? 0x8bee352e : 0x39ee352e);
                c.drawPath(path,p);
            }
            if (play || focus || down) {
                p.setColor(play ? (focus || down ? INK : 0x6e20151a) : RED);
                p.setStrokeWidth(Math.max(2, slant*.26f));
                for (int i = 0; i < (play ? 3 : 1); i++) {
                    float x = play ? b.right - (i*.52f + .62f)*slant : b.left + slant * 1.20f;
                    c.drawLine(x, b.top, x-slant, b.bottom, p);
                }
            } else {
                p.setColor(0x2bf7e9cc);
                p.setStrokeWidth(1);
                c.drawLine(b.left + slant, b.bottom-1, b.right-slant, b.bottom-1, p);
            }
        }
    }
}
