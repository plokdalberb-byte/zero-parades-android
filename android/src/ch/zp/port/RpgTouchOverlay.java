package ch.zp.port;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;

import java.util.HashMap;
import java.util.Map;

/**
 * Minimalist dark translucent virtual Xbox gamepad overlay (backed directly by XInput HLE).
 * Layout:
 *   Top-center: Map (Back), Start (Menu)
 *   Top-right : ⚙ (toggle HUD), Pad × (toggle virtual gamepad visibility)
 *   Left      : LT, LB, 4-way D-Pad (↑↓←→), Left analog stick L + LS
 *   Right     : RT, RB, Y/X/B/A diamond, Right analog stick R + RS
 *
 * True multi-touch support + full pass-through to touch-to-mouse on empty screen areas.
 */
public class RpgTouchOverlay extends View {
    public interface OnSettingsClickListener {
        void onToggleHud();
    }

    // Standard XInput bitmasks
    public static final int DPAD_UP        = 0x0001;
    public static final int DPAD_DOWN      = 0x0002;
    public static final int DPAD_LEFT      = 0x0004;
    public static final int DPAD_RIGHT     = 0x0008;
    public static final int START          = 0x0010;
    public static final int BACK           = 0x0020;
    public static final int LEFT_THUMB     = 0x0040;
    public static final int RIGHT_THUMB    = 0x0080;
    public static final int LEFT_SHOULDER  = 0x0100;
    public static final int RIGHT_SHOULDER = 0x0200;
    public static final int BTN_A          = 0x1000;
    public static final int BTN_B          = 0x2000;
    public static final int BTN_X          = 0x4000;
    public static final int BTN_Y          = 0x8000;

    private static final int KIND_BTN    = 0;
    private static final int KIND_LT     = 1;
    private static final int KIND_RT     = 2;
    private static final int KIND_LSTICK = 3;
    private static final int KIND_RSTICK = 4;
    private static final int KIND_GEAR   = 5;
    private static final int KIND_TOGGLE = 6;
    private static final int KIND_DPAD   = 7;

    private static final class Control {
        final String label;
        final int kind;
        final int mask;
        final boolean circle;
        final RectF rect = new RectF();
        float cx, cy, radius;
        boolean pressed;

        Control(String label, int kind, int mask, boolean circle) {
            this.label = label;
            this.kind = kind;
            this.mask = mask;
            this.circle = circle;
        }

        boolean hit(float x, float y) {
            if (circle) {
                float dx = x - cx;
                float dy = y - cy;
                float r = radius * 1.18f;
                return dx * dx + dy * dy <= r * r;
            }
            float pad = 8f;
            return x >= rect.left - pad && x <= rect.right + pad
                    && y >= rect.top - pad && y <= rect.bottom + pad;
        }
    }

    private final Paint fillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint fillPressedPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint strokePressedPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint knobPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private float textCenterOffset;

    private final Control btnMap = new Control("Map", KIND_BTN, BACK, false);
    private final Control btnStart = new Control("Start", KIND_BTN, START, false);
    private final Control btnGear = new Control("\u2699", KIND_GEAR, 0, false);
    private final Control btnPadToggle = new Control("Pad \u00D7", KIND_TOGGLE, 0, false);

    private final Control btnLT = new Control("LT", KIND_LT, 0, false);
    private final Control btnLB = new Control("LB", KIND_BTN, LEFT_SHOULDER, false);
    private final Control btnRT = new Control("RT", KIND_RT, 0, false);
    private final Control btnRB = new Control("RB", KIND_BTN, RIGHT_SHOULDER, false);

    private final Control dpadUp = new Control("\u2191", KIND_DPAD, DPAD_UP, false);
    private final Control dpadDown = new Control("\u2193", KIND_DPAD, DPAD_DOWN, false);
    private final Control dpadLeft = new Control("\u2190", KIND_DPAD, DPAD_LEFT, false);
    private final Control dpadRight = new Control("\u2192", KIND_DPAD, DPAD_RIGHT, false);
    private final RectF dpadBounds = new RectF();

    private final Control stickL = new Control("L", KIND_LSTICK, 0, true);
    private final Control stickR = new Control("R", KIND_RSTICK, 0, true);
    private final Control btnLS = new Control("LS", KIND_BTN, LEFT_THUMB, true);
    private final Control btnRS = new Control("RS", KIND_BTN, RIGHT_THUMB, true);

    private final Control btnY = new Control("Y", KIND_BTN, BTN_Y, true);
    private final Control btnX = new Control("X", KIND_BTN, BTN_X, true);
    private final Control btnB = new Control("B", KIND_BTN, BTN_B, true);
    private final Control btnA = new Control("A", KIND_BTN, BTN_A, true);

    private final Control[] padControls = new Control[]{
            btnMap, btnStart,
            btnLT, btnLB, btnRT, btnRB,
            dpadUp, dpadDown, dpadLeft, dpadRight,
            btnLS, btnRS,
            btnY, btnX, btnB, btnA,
            stickL, stickR
    };

    private boolean padVisible = true;
    private OnSettingsClickListener settingsListener;

    // Virtual stick normalized axes (-1..1, +Y = UP)
    private float vLx = 0f, vLy = 0f, vRx = 0f, vRy = 0f;
    private float drawLx, drawLy, drawRx, drawRy;
    private int vDpadMask = 0;

    // Hardware controller state (combined seamlessly with virtual touch controls)
    private int hwButtons = 0;
    private int hwLt = 0, hwRt = 0;
    private float hwLx = 0f, hwLy = 0f, hwRx = 0f, hwRy = 0f;

    // Pointer ID -> active Control
    private final Map<Integer, Control> activePointers = new HashMap<>();

    public RpgTouchOverlay(Context ctx) {
        super(ctx);
        setFocusable(false);

        fillPaint.setStyle(Paint.Style.FILL);
        fillPaint.setColor(Color.argb(72, 10, 12, 18));

        fillPressedPaint.setStyle(Paint.Style.FILL);
        fillPressedPaint.setColor(Color.argb(135, 225, 232, 245));

        strokePaint.setStyle(Paint.Style.STROKE);
        strokePaint.setColor(Color.argb(175, 230, 236, 245));
        strokePaint.setStrokeWidth(2.4f);

        strokePressedPaint.setStyle(Paint.Style.STROKE);
        strokePressedPaint.setColor(Color.argb(255, 255, 255, 255));
        strokePressedPaint.setStrokeWidth(3.6f);

        knobPaint.setStyle(Paint.Style.FILL);
        knobPaint.setColor(Color.argb(125, 230, 236, 245));

        textPaint.setColor(Color.argb(235, 242, 246, 252));
        textPaint.setTextAlign(Paint.Align.CENTER);
        textPaint.setTypeface(Typeface.create(Typeface.SANS_SERIF, Typeface.NORMAL));
    }

    public void setOnSettingsClickListener(OnSettingsClickListener listener) {
        this.settingsListener = listener;
    }

    public boolean isRmbMode() {
        return false;
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        layoutControls(w, h);
    }

    private void setRect(Control c, float left, float top, float width, float height) {
        c.rect.set(left, top, left + width, top + height);
        c.cx = left + width * 0.5f;
        c.cy = top + height * 0.5f;
    }

    private void setCircle(Control c, float cx, float cy, float radius) {
        c.cx = cx;
        c.cy = cy;
        c.radius = radius;
        c.rect.set(cx - radius, cy - radius, cx + radius, cy + radius);
    }

    private void layoutControls(int w, int h) {
        if (w <= 0 || h <= 0) return;
        float unit = Math.min(w / 22.0f, h / 10.2f);
        float marginX = w * 0.022f;
        float marginTop = h * 0.032f;

        strokePaint.setStrokeWidth(Math.max(2f, unit * 0.032f));
        strokePressedPaint.setStrokeWidth(Math.max(3f, unit * 0.048f));
        textPaint.setTextSize(unit * 0.34f);
        textCenterOffset = (textPaint.ascent() + textPaint.descent()) * 0.5f;

        // Top-center: Map & Start
        float topW = unit * 1.95f;
        float topH = unit * 0.78f;
        float topGap = unit * 0.45f;
        setRect(btnMap, w * 0.5f - topGap * 0.5f - topW, marginTop, topW, topH);
        setRect(btnStart, w * 0.5f + topGap * 0.5f, marginTop, topW, topH);

        // Top-right: ⚙ & Pad ×
        float padW = unit * 1.48f;
        float gearW = unit * 0.88f;
        setRect(btnPadToggle, w - marginX - padW, marginTop, padW, topH);
        setRect(btnGear, btnPadToggle.rect.left - unit * 0.22f - gearW, marginTop, gearW, topH);

        // Shoulder / Trigger buttons (LT/LB left, RT/RB right)
        float trigW = unit * 1.85f;
        float trigH = unit * 0.84f;
        float trigY1 = h * 0.27f;
        float trigY2 = trigY1 + trigH + unit * 0.22f;
        setRect(btnLT, marginX, trigY1, trigW, trigH);
        setRect(btnLB, marginX, trigY2, trigW, trigH);
        setRect(btnRT, w - marginX - trigW, trigY1, trigW, trigH);
        setRect(btnRB, w - marginX - trigW, trigY2, trigW, trigH);

        // Left analog stick (L) + LS
        float stickRad = unit * 1.38f;
        float lStickCx = marginX + stickRad + unit * 0.28f;
        float lStickCy = h - marginTop - stickRad - unit * 0.35f;
        setCircle(stickL, lStickCx, lStickCy, stickRad);
        setCircle(btnLS, lStickCx + stickRad * 1.15f, lStickCy + stickRad * 0.72f, unit * 0.48f);

        // D-Pad (4-way cross to the upper-right of Left stick, matching reference layout)
        float dpCell = unit * 0.86f;
        float dpStep = dpCell * 1.02f;
        float dpCx = lStickCx + stickRad * 1.65f;
        float dpCy = h * 0.61f;
        setRect(dpadUp, dpCx - dpCell * 0.5f, dpCy - dpStep - dpCell * 0.5f, dpCell, dpCell);
        setRect(dpadDown, dpCx - dpCell * 0.5f, dpCy + dpStep - dpCell * 0.5f, dpCell, dpCell);
        setRect(dpadLeft, dpCx - dpStep - dpCell * 0.5f, dpCy - dpCell * 0.5f, dpCell, dpCell);
        setRect(dpadRight, dpCx + dpStep - dpCell * 0.5f, dpCy - dpCell * 0.5f, dpCell, dpCell);
        dpadBounds.set(
                dpadLeft.rect.left - dpCell * 0.2f,
                dpadUp.rect.top - dpCell * 0.2f,
                dpadRight.rect.right + dpCell * 0.2f,
                dpadDown.rect.bottom + dpCell * 0.2f
        );

        // Right face buttons diamond (Y top, X left, B right, A bottom)
        float faceRad = unit * 0.58f;
        float faceSpread = faceRad * 1.85f;
        float faceCx = w - marginX - faceRad - faceSpread - unit * 0.15f;
        float faceCy = h * 0.66f;
        setCircle(btnY, faceCx, faceCy - faceSpread, faceRad);
        setCircle(btnX, faceCx - faceSpread, faceCy, faceRad);
        setCircle(btnB, faceCx + faceSpread, faceCy, faceRad);
        setCircle(btnA, faceCx, faceCy + faceSpread, faceRad);

        // Right analog stick (R) + RS (to the left-bottom of face buttons, matching reference layout)
        float rStickCx = faceCx - faceSpread - stickRad * 1.38f;
        float rStickCy = h - marginTop - stickRad - unit * 0.22f;
        setCircle(stickR, rStickCx, rStickCy, stickRad);
        setCircle(btnRS, rStickCx - stickRad * 1.15f, rStickCy + stickRad * 0.72f, unit * 0.48f);
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);

        // Always draw top-right Pad toggle + Settings gear
        drawRectBtn(canvas, btnGear, btnGear.label);
        drawRectBtn(canvas, btnPadToggle, padVisible ? "Pad \u00D7" : "Pad");

        if (!padVisible) {
            return;
        }

        // Top-center Map & Start
        drawRectBtn(canvas, btnMap, btnMap.label);
        drawRectBtn(canvas, btnStart, btnStart.label);

        // Triggers & Bumpers
        drawRectBtn(canvas, btnLT, btnLT.label);
        drawRectBtn(canvas, btnLB, btnLB.label);
        drawRectBtn(canvas, btnRT, btnRT.label);
        drawRectBtn(canvas, btnRB, btnRB.label);

        // D-Pad
        drawDpadBtn(canvas, dpadUp);
        drawDpadBtn(canvas, dpadDown);
        drawDpadBtn(canvas, dpadLeft);
        drawDpadBtn(canvas, dpadRight);

        // Face buttons & LS/RS
        drawCircleBtn(canvas, btnY);
        drawCircleBtn(canvas, btnX);
        drawCircleBtn(canvas, btnB);
        drawCircleBtn(canvas, btnA);
        drawCircleBtn(canvas, btnLS);
        drawCircleBtn(canvas, btnRS);

        // Analog Sticks L & R
        drawLx = vLx; drawLy = vLy; drawRx = vRx; drawRy = vRy;
        drawStick(canvas, stickL, vLx, vLy);
        drawStick(canvas, stickR, vRx, vRy);
    }

    private void drawRectBtn(Canvas canvas, Control c, String label) {
        float corner = c.rect.height() * 0.24f;
        canvas.drawRoundRect(c.rect, corner, corner, c.pressed ? fillPressedPaint : fillPaint);
        canvas.drawRoundRect(c.rect, corner, corner, c.pressed ? strokePressedPaint : strokePaint);
        drawCenteredText(canvas, label, c.cx, c.cy, c.pressed);
    }

    private void drawDpadBtn(Canvas canvas, Control c) {
        boolean active = (vDpadMask & c.mask) != 0;
        float corner = c.rect.height() * 0.22f;
        canvas.drawRoundRect(c.rect, corner, corner, active ? fillPressedPaint : fillPaint);
        canvas.drawRoundRect(c.rect, corner, corner, active ? strokePressedPaint : strokePaint);
        drawCenteredText(canvas, c.label, c.cx, c.cy, active);
    }

    private void drawCircleBtn(Canvas canvas, Control c) {
        canvas.drawCircle(c.cx, c.cy, c.radius, c.pressed ? fillPressedPaint : fillPaint);
        canvas.drawCircle(c.cx, c.cy, c.radius, c.pressed ? strokePressedPaint : strokePaint);
        drawCenteredText(canvas, c.label, c.cx, c.cy, c.pressed);
    }

    private void drawStick(Canvas canvas, Control c, float ax, float ay) {
        canvas.drawCircle(c.cx, c.cy, c.radius, fillPaint);
        canvas.drawCircle(c.cx, c.cy, c.radius, c.pressed ? strokePressedPaint : strokePaint);
        float maxTravel = c.radius * 0.56f;
        float kx = c.cx + ax * maxTravel;
        float ky = c.cy - ay * maxTravel; // XInput +Y is UP, Android canvas -Y is UP
        float knobRad = c.radius * 0.36f;
        canvas.drawCircle(kx, ky, knobRad, c.pressed ? fillPressedPaint : knobPaint);
        drawCenteredText(canvas, c.label, kx, ky, c.pressed);
    }

    private void drawCenteredText(Canvas canvas, String text, float cx, float cy, boolean dark) {
        textPaint.setColor(dark ? Color.argb(245, 18, 22, 30) : Color.argb(235, 242, 246, 252));
        float baseline = cy - textCenterOffset;
        canvas.drawText(text, cx, baseline, textPaint);
    }

    private Control hitTest(float x, float y) {
        if (btnPadToggle.hit(x, y)) return btnPadToggle;
        if (btnGear.hit(x, y)) return btnGear;
        if (!padVisible) return null;
        for (Control c : padControls) {
            if (c.hit(x, y)) {
                return c;
            }
        }
        if (dpadBounds.contains(x, y)) {
            return dpadUp; // D-pad container capture
        }
        return null;
    }

    private void updateDpadFromPoint(float x, float y) {
        float cx = (dpadLeft.cx + dpadRight.cx) * 0.5f;
        float cy = (dpadUp.cy + dpadDown.cy) * 0.5f;
        float dx = x - cx;
        float dy = y - cy;
        float dead = dpadUp.rect.width() * 0.28f;
        int mask = 0;
        if (dy < -dead) mask |= DPAD_UP;
        if (dy > dead) mask |= DPAD_DOWN;
        if (dx < -dead) mask |= DPAD_LEFT;
        if (dx > dead) mask |= DPAD_RIGHT;
        vDpadMask = mask;
    }

    private void updateStickFromPoint(Control stick, float x, float y) {
        float maxTravel = Math.max(1f, stick.radius * 0.62f);
        float dx = (x - stick.cx) / maxTravel;
        float dy = -(y - stick.cy) / maxTravel; // +Y = UP in XInput
        float len = (float) Math.hypot(dx, dy);
        if (len > 1f) {
            dx /= len;
            dy /= len;
        } else if (len < 0.08f) {
            dx = 0f;
            dy = 0f;
        }
        if (stick.kind == KIND_LSTICK) {
            vLx = dx;
            vLy = dy;
        } else {
            vRx = dx;
            vRy = dy;
        }
    }

    @Override
    public boolean onTouchEvent(MotionEvent ev) {
        int action = ev.getActionMasked();
        int idx = ev.getActionIndex();
        int pid = ev.getPointerId(idx);

        switch (action) {
            case MotionEvent.ACTION_DOWN:
            case MotionEvent.ACTION_POINTER_DOWN: {
                float x = ev.getX(idx);
                float y = ev.getY(idx);
                Control hit = hitTest(x, y);
                if (hit == null) {
                    // Pass unhandled touches straight down to SurfaceView touch-to-mouse!
                    return !activePointers.isEmpty();
                }
                hit.pressed = true;
                activePointers.put(pid, hit);
                if (hit.kind == KIND_LSTICK || hit.kind == KIND_RSTICK) {
                    updateStickFromPoint(hit, x, y);
                } else if (hit.kind == KIND_DPAD) {
                    updateDpadFromPoint(x, y);
                }
                pushStateToNative();
                invalidate();
                return true;
            }

            case MotionEvent.ACTION_MOVE: {
                if (activePointers.isEmpty()) {
                    return false;
                }
                float prevLx = vLx, prevLy = vLy, prevRx = vRx, prevRy = vRy;
                int prevPad = vDpadMask;
                for (int i = 0; i < ev.getPointerCount(); i++) {
                    int id = ev.getPointerId(i);
                    Control c = activePointers.get(id);
                    if (c == null) continue;
                    float x = ev.getX(i);
                    float y = ev.getY(i);
                    if (c.kind == KIND_LSTICK || c.kind == KIND_RSTICK) {
                        updateStickFromPoint(c, x, y);
                    } else if (c.kind == KIND_DPAD) {
                        updateDpadFromPoint(x, y);
                    }
                }
                if (prevLx != vLx || prevLy != vLy || prevRx != vRx || prevRy != vRy || prevPad != vDpadMask) {
                    pushStateToNative();
                    // Report every input immediately. Repaint only if a knob
                    // moved a visible distance since the last drawn frame.
                    if (prevPad != vDpadMask || Math.abs(drawLx-vLx)*stickL.radius >= 1f
                            || Math.abs(drawLy-vLy)*stickL.radius >= 1f
                            || Math.abs(drawRx-vRx)*stickR.radius >= 1f
                            || Math.abs(drawRy-vRy)*stickR.radius >= 1f) postInvalidateOnAnimation();
                }
                return true;
            }

            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_POINTER_UP:
            case MotionEvent.ACTION_CANCEL: {
                Control c = activePointers.remove(pid);
                if (c != null) {
                    c.pressed = false;
                    if (c.kind == KIND_LSTICK) {
                        vLx = 0f;
                        vLy = 0f;
                    } else if (c.kind == KIND_RSTICK) {
                        vRx = 0f;
                        vRy = 0f;
                    } else if (c.kind == KIND_DPAD) {
                        vDpadMask = 0;
                    } else if (c.kind == KIND_TOGGLE && action != MotionEvent.ACTION_CANCEL) {
                        padVisible = !padVisible;
                        if (!padVisible) {
                            clearVirtualState();
                        }
                    } else if (c.kind == KIND_GEAR && action != MotionEvent.ACTION_CANCEL) {
                        if (settingsListener != null) {
                            settingsListener.onToggleHud();
                        }
                    }
                    pushStateToNative();
                    invalidate();
                    return true;
                }
                if (action == MotionEvent.ACTION_CANCEL) {
                    clearVirtualState();
                    pushStateToNative();
                    invalidate();
                }
                return !activePointers.isEmpty();
            }
            default:
                return !activePointers.isEmpty();
        }
    }

    private void clearVirtualState() {
        activePointers.clear();
        for (Control c : padControls) {
            c.pressed = false;
        }
        vLx = 0f;
        vLy = 0f;
        vRx = 0f;
        vRy = 0f;
        vDpadMask = 0;
    }

    /** Handles physical Bluetooth/USB gamepad key presses and combines with virtual overlay. */
    public boolean onHardwareKey(int keyCode, boolean down) {
        int bit = 0;
        switch (keyCode) {
            case KeyEvent.KEYCODE_BUTTON_A: bit = BTN_A; break;
            case KeyEvent.KEYCODE_BUTTON_B: bit = BTN_B; break;
            case KeyEvent.KEYCODE_BUTTON_X: bit = BTN_X; break;
            case KeyEvent.KEYCODE_BUTTON_Y: bit = BTN_Y; break;
            case KeyEvent.KEYCODE_BUTTON_L1: bit = LEFT_SHOULDER; break;
            case KeyEvent.KEYCODE_BUTTON_R1: bit = RIGHT_SHOULDER; break;
            case KeyEvent.KEYCODE_BUTTON_THUMBL: bit = LEFT_THUMB; break;
            case KeyEvent.KEYCODE_BUTTON_THUMBR: bit = RIGHT_THUMB; break;
            case KeyEvent.KEYCODE_BUTTON_START: bit = START; break;
            case KeyEvent.KEYCODE_BUTTON_SELECT: bit = BACK; break;
            case KeyEvent.KEYCODE_DPAD_UP: bit = DPAD_UP; break;
            case KeyEvent.KEYCODE_DPAD_DOWN: bit = DPAD_DOWN; break;
            case KeyEvent.KEYCODE_DPAD_LEFT: bit = DPAD_LEFT; break;
            case KeyEvent.KEYCODE_DPAD_RIGHT: bit = DPAD_RIGHT; break;
            case KeyEvent.KEYCODE_BUTTON_L2:
                hwLt = down ? 255 : 0;
                pushStateToNative();
                return true;
            case KeyEvent.KEYCODE_BUTTON_R2:
                hwRt = down ? 255 : 0;
                pushStateToNative();
                return true;
            default:
                return false;
        }
        if (down) hwButtons |= bit;
        else hwButtons &= ~bit;
        pushStateToNative();
        return true;
    }

    /** Handles physical Bluetooth/USB analog sticks, triggers, and D-pad hat axes. */
    public boolean onHardwareMotion(MotionEvent ev) {
        if ((ev.getSource() & InputDevice.SOURCE_JOYSTICK) != InputDevice.SOURCE_JOYSTICK) {
            return false;
        }
        hwLx = deadzone(ev.getAxisValue(MotionEvent.AXIS_X));
        hwLy = deadzone(-ev.getAxisValue(MotionEvent.AXIS_Y));
        hwRx = deadzone(ev.getAxisValue(MotionEvent.AXIS_Z));
        hwRy = deadzone(-ev.getAxisValue(MotionEvent.AXIS_RZ));

        float lt = Math.max(ev.getAxisValue(MotionEvent.AXIS_LTRIGGER), ev.getAxisValue(MotionEvent.AXIS_BRAKE));
        float rt = Math.max(ev.getAxisValue(MotionEvent.AXIS_RTRIGGER), ev.getAxisValue(MotionEvent.AXIS_GAS));
        hwLt = clampByte(lt * 255f);
        hwRt = clampByte(rt * 255f);

        float hx = ev.getAxisValue(MotionEvent.AXIS_HAT_X);
        float hy = ev.getAxisValue(MotionEvent.AXIS_HAT_Y);
        hwButtons &= ~(DPAD_LEFT | DPAD_RIGHT | DPAD_UP | DPAD_DOWN);
        if (hx < -0.5f) hwButtons |= DPAD_LEFT;
        if (hx > 0.5f) hwButtons |= DPAD_RIGHT;
        if (hy < -0.5f) hwButtons |= DPAD_UP;
        if (hy > 0.5f) hwButtons |= DPAD_DOWN;

        pushStateToNative();
        return true;
    }

    private static float deadzone(float v) {
        return Math.abs(v) < 0.12f ? 0f : Math.max(-1f, Math.min(1f, v));
    }

    private static int clampByte(float v) {
        return Math.max(0, Math.min(255, Math.round(v)));
    }

    private static int axisToShort(float a, float b) {
        float v = Math.max(-1f, Math.min(1f, a + b));
        return Math.max(-32768, Math.min(32767, Math.round(v * 32767f)));
    }

    private void pushStateToNative() {
        int buttons = hwButtons | vDpadMask;
        for (Control c : padControls) {
            if (c.kind == KIND_BTN && c.pressed) {
                buttons |= c.mask;
            }
        }
        int lt = Math.max(hwLt, btnLT.pressed ? 255 : 0);
        int rt = Math.max(hwRt, btnRT.pressed ? 255 : 0);
        int lx = axisToShort(vLx, hwLx);
        int ly = axisToShort(vLy, hwLy);
        int rx = axisToShort(vRx, hwRx);
        int ry = axisToShort(vRy, hwRy);
        NativeBridge.nativeGamepadState(buttons, lt, rt, lx, ly, rx, ry);
    }
}
