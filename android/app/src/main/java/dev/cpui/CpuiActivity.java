package dev.cpui;

import android.app.ActivityManager;
import android.content.ClipData;
import android.content.ContentUris;
import android.content.ContentValues;
import android.app.NativeActivity;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.Manifest;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.FileWriter;
import java.util.ArrayList;
import android.webkit.MimeTypeMap;
import android.graphics.Insets;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Parcelable;
import android.provider.MediaStore;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

/**
 * A {@link NativeActivity} that lets input methods compose text, such as pinyin, into CPUI text
 * inputs.
 *
 * <p>Declare it in the manifest in place of {@code android.app.NativeActivity}.
 */
public class CpuiActivity extends NativeActivity {
    private static final int LIGHT_BARS = 0x8 | 0x10;

    private CpuiInputView input;

    /** Whether a press of back goes to CPUI, which has a popup or dialog to close. */
    private boolean backHandled;

    /** Receives back where the system calls callbacks, from Android 13 (API 33). */
    private Object backCallback;

    /** Sends a press of back to CPUI as Escape; registered by CPUI. */
    private static native void backEvent();

    private static final int REQ_PICK_FILES = 1002;
    /** Rust 侧通过轮询 cacheDir/hwshare_shared/token.txt 得知有新文件。 */
    private boolean appBackIntercept;

    /**
     * Sends the insets of the system bars, display cutout and keyboard in pixels; registered by
     * CPUI.
     */
    private static native void insetsChanged(int left, int top, int right, int bottom);

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        handleShareIntent(getIntent());
        ensureNotifyChannel();
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1001);
        }
        input = new CpuiInputView(this);
        addContentView(input, new ViewGroup.LayoutParams(1, 1));
        if (Build.VERSION.SDK_INT >= 33) {
            backCallback = (OnBackInvokedCallback) CpuiActivity::backEvent;
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleShareIntent(intent);
    }

    @Override
    protected void onResume() {
        super.onResume();
        // 回到前台时清掉“收到传输请求”通知
        try {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(9001);
        } catch (Exception ignored) {
        }
    }

    private static final String NOTIFY_CHANNEL = "hwshare_incoming";

    private void ensureNotifyChannel() {
        if (Build.VERSION.SDK_INT < 26) {
            return;
        }
        try {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return;
            NotificationChannel ch = new NotificationChannel(
                    NOTIFY_CHANNEL, "传输请求", NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription("有人想通过华为互传发送文件时提醒");
            ch.enableVibration(true);
            ch.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);
            nm.createNotificationChannel(ch);
        } catch (Exception ignored) {
        }
    }

    /**
     * 收到传输请求时由 Rust 调用：发高优先级通知，并尽量把 App 拉到前台。
     */
    public void hwshareIncoming(final String msg) {
        ensureNotifyChannel();
        Intent open = new Intent(this, CpuiActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP
                | Intent.FLAG_ACTIVITY_REORDER_TO_FRONT
                | Intent.FLAG_ACTIVITY_NEW_TASK);
        try {
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= 23) {
                flags |= PendingIntent.FLAG_IMMUTABLE;
            }
            PendingIntent pi = PendingIntent.getActivity(this, 0, open, flags);
            Notification.Builder b = Build.VERSION.SDK_INT >= 26
                    ? new Notification.Builder(this, NOTIFY_CHANNEL)
                    : new Notification.Builder(this);
            b.setSmallIcon(android.R.drawable.stat_sys_download_done)
                    .setContentTitle("华为互传：收到传输请求")
                    .setContentText(msg)
                    .setStyle(new Notification.BigTextStyle().bigText(msg))
                    .setAutoCancel(true)
                    .setContentIntent(pi)
                    .setPriority(Notification.PRIORITY_HIGH)
                    .setCategory(Notification.CATEGORY_MESSAGE)
                    .setDefaults(Notification.DEFAULT_ALL);
            if (Build.VERSION.SDK_INT >= 29) {
                b.setFullScreenIntent(pi, true);
            }
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.notify(9001, b.build());
        } catch (Exception ignored) {
        }
        try {
            startActivity(open);
        } catch (Exception ignored) {
        }
        try {
            ActivityManager am = (ActivityManager) getSystemService(Context.ACTIVITY_SERVICE);
            if (am != null) am.moveTaskToFront(getTaskId(), 0);
        } catch (Exception ignored) {
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_PICK_FILES) {
            logFile("onActivityResult picker: resultCode=" + resultCode + " data=" + (data != null));
            if (resultCode == RESULT_OK && data != null) {
                try {
                    ArrayList<Uri> uris = collectUris(data);
                    logFile("picker collected uris=" + uris.size() + " dataUri=" + data.getData() + " clip=" + (data.getClipData() != null ? data.getClipData().getItemCount() : 0));
                    if (!uris.isEmpty()) {
                        copyUrisToShared(uris);
                    } else {
                        writePickToken();
                    }
                } catch (Throwable t) {
                    logFile("picker error: " + t);
                }
            }
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    /** 追加一行诊断日志到 cacheDir/hwshare_shared/android.log（Rust 会读取并显示在设置页日志里）。 */
    private void logFile(String msg) {
        try {
            File dir = new File(getCacheDir(), "hwshare_shared");
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
            File f = new File(dir, "android.log");
            if (f.length() > 200 * 1024) {
                //noinspection ResultOfMethodCallIgnored
                f.delete();
            }
            try (FileWriter w = new FileWriter(f, true)) {
                w.write(new java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(new java.util.Date())
                        + " " + msg + "\n");
            }
        } catch (Throwable ignored) {
        }
    }

    private void writePickToken() {
        try {
            File dir = new File(getCacheDir(), "hwshare_shared");
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
            try (FileWriter w = new FileWriter(new File(dir, "token.txt"))) {
                w.write(Long.toString(System.nanoTime()));
            }
        } catch (Throwable ignored) {
        }
    }

    /** App 内点击“选择文件”时由 Rust 调用：打开系统文件选择器（可多选）。 */
    public void hwsharePickFiles() {
        runOnUiThread(() -> {
            logFile("hwsharePickFiles: opening system picker");
            try {
                Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                i.addCategory(Intent.CATEGORY_OPENABLE);
                i.setType("*/*");
                i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
                startActivityForResult(i, REQ_PICK_FILES);
            } catch (Throwable t) {
                logFile("ACTION_OPEN_DOCUMENT failed: " + t + "，改用 ACTION_GET_CONTENT");
                try {
                    Intent i = new Intent(Intent.ACTION_GET_CONTENT);
                    i.addCategory(Intent.CATEGORY_OPENABLE);
                    i.setType("*/*");
                    i.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
                    i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    startActivityForResult(Intent.createChooser(i, "选择文件"), REQ_PICK_FILES);
                } catch (Throwable t2) {
                    logFile("ACTION_GET_CONTENT failed: " + t2);
                }
            }
        });
    }

    /** 接收系统分享（ACTION_SEND / ACTION_SEND_MULTIPLE）：把文件拷到 cacheDir/hwshare_shared 并写 list.txt。 */
    private void handleShareIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        String action = intent.getAction();
        if (!Intent.ACTION_SEND.equals(action) && !Intent.ACTION_SEND_MULTIPLE.equals(action)) {
            return;
        }
        try {
            ArrayList<Uri> uris = collectUris(intent);
            logFile("handleShareIntent action=" + action + " uris=" + uris.size());
            if (uris.isEmpty()) {
                return;
            }
            copyUrisToShared(uris);
        } catch (Throwable ignored) {
            // 某些分享方的 EXTRA_STREAM 类型不符合预期：绝不能让 App 闪退
        }
    }

    /** 安全收集 URI：intent.getData() / EXTRA_STREAM / ClipData 都兼容。 */
    private ArrayList<Uri> collectUris(Intent intent) {
        ArrayList<Uri> uris = new ArrayList<>();
        try {
            // ACTION_OPEN_DOCUMENT 单选时 AOSP/DocumentsUI 把 URI 放在 data 里（不是 EXTRA_STREAM）
            Uri dataUri = intent.getData();
            if (dataUri != null) {
                uris.add(dataUri);
            }
        } catch (Throwable ignored) {
        }
        try {
            Bundle extras = intent.getExtras();
            if (extras != null) {
                addUris(uris, extras.get(Intent.EXTRA_STREAM));
            }
        } catch (Throwable ignored) {
        }
        try {
            ClipData clip = intent.getClipData();
            if (clip != null) {
                for (int i = 0; i < clip.getItemCount(); i++) {
                    Uri u = clip.getItemAt(i).getUri();
                    if (u != null && !uris.contains(u)) uris.add(u);
                }
            }
        } catch (Throwable ignored) {
        }
        return uris;
    }

    private void addUris(ArrayList<Uri> out, Object obj) {
        if (obj == null) {
            return;
        }
        try {
            if (obj instanceof Uri) {
                out.add((Uri) obj);
            } else if (obj instanceof ArrayList) {
                for (Object o : (ArrayList<?>) obj) {
                    addUris(out, o);
                }
            } else if (obj instanceof Parcelable[]) {
                for (Parcelable p : (Parcelable[]) obj) {
                    if (p instanceof Uri) out.add((Uri) p);
                }
            } else if (obj instanceof String) {
                Uri u = Uri.parse((String) obj);
                if (u != null) out.add(u);
            }
        } catch (Throwable ignored) {
        }
    }

    private void copyUrisToShared(ArrayList<Uri> uris) {
        File dir = new File(getCacheDir(), "hwshare_shared");
        //noinspection ResultOfMethodCallIgnored
        dir.mkdirs();
        StringBuilder names = new StringBuilder();
        int idx = 0;
        for (Uri u : uris) {
            String name = queryDisplayName(u);
            if (name == null || name.trim().isEmpty()) {
                name = "shared_" + System.currentTimeMillis() + "_" + idx;
            }
            name = new File(name).getName();
            if (name.isEmpty() || name.equals(".") || name.equals("..")) {
                name = "shared_" + idx;
            }
            File out = new File(dir, name);
            try (InputStream in = getContentResolver().openInputStream(u);
                 OutputStream os = new FileOutputStream(out)) {
                if (in == null) {
                    logFile("copy fail: openInputStream null for " + u);
                    continue;
                }
                byte[] buf = new byte[65536];
                int n;
                long total = 0;
                while ((n = in.read(buf)) > 0) {
                    os.write(buf, 0, n);
                    total += n;
                }
                names.append(name).append('\n');
                logFile("copied " + name + " bytes=" + total + " from " + u);
            } catch (Throwable t) {
                logFile("copy fail: " + name + " from " + u + " err=" + t);
            }
            idx++;
        }
        try (FileWriter w = new FileWriter(new File(dir, "list.txt"))) {
            w.write(names.toString());
        } catch (Throwable ignored) {
        }
        writePickToken();
    }

    private String mimeOf(String name) {
        String ext = "";
        int dot = name.lastIndexOf('.');
        if (dot >= 0 && dot + 1 < name.length()) {
            ext = name.substring(dot + 1).toLowerCase();
        }
        String m = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
        return m != null ? m : "application/octet-stream";
    }

    /** 把 App 私有文件导出到公共下载目录 Download/hwshare-recv，返回 MediaStore Uri。 */
    private Uri exportToDownloads(String path, String name) {
        if (Build.VERSION.SDK_INT < 29) {
            return null;
        }
        try {
            Uri collection = MediaStore.Downloads.EXTERNAL_CONTENT_URI;
            String rel = Environment.DIRECTORY_DOWNLOADS + "/hwshare-recv";
            // 已经导出过就直接复用（即使 App 私有缓存已清理）
            try (Cursor c = getContentResolver().query(
                    collection,
                    new String[]{MediaStore.MediaColumns._ID, MediaStore.MediaColumns.SIZE},
                    MediaStore.MediaColumns.DISPLAY_NAME + "=? AND " + MediaStore.MediaColumns.RELATIVE_PATH + "=?",
                    new String[]{name, rel + "/"},
                    null)) {
                if (c != null && c.moveToFirst()) {
                    return ContentUris.withAppendedId(collection, c.getLong(0));
                }
            }
            File src = new File(path);
            if (!src.isFile()) {
                return null;
            }
            ContentValues cv = new ContentValues();
            cv.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
            cv.put(MediaStore.MediaColumns.MIME_TYPE, mimeOf(name));
            cv.put(MediaStore.MediaColumns.RELATIVE_PATH, rel);
            cv.put(MediaStore.MediaColumns.IS_PENDING, 1);
            Uri uri = getContentResolver().insert(collection, cv);
            if (uri == null) {
                return null;
            }
            try (InputStream in = new FileInputStream(src);
                 OutputStream os = getContentResolver().openOutputStream(uri)) {
                if (os == null) {
                    getContentResolver().delete(uri, null, null);
                    return null;
                }
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    os.write(buf, 0, n);
                }
            }
            cv.clear();
            cv.put(MediaStore.MediaColumns.IS_PENDING, 0);
            getContentResolver().update(uri, cv, null, null);
            return uri;
        } catch (Throwable t) {
            return null;
        }
    }

    /** Rust 收到文件后调用：自动导出到公共目录 Download/hwshare-recv。 */
    public void hwshareExportFile(final String path, final String name) {
        runOnUiThread(() -> {
            try {
                Uri u = exportToDownloads(path, name);
                logFile("export " + name + " -> " + (u != null ? u.toString() : "FAILED"));
            } catch (Throwable ignored) {
            }
        });
    }

    /** Rust 调用：文件操作（open / share / reveal）。 */
    public void hwshareFileAction(final String action, final String path, final String name) {
        runOnUiThread(() -> {
            try {
                if ("reveal".equals(action)) {
                    try {
                        Intent i = new Intent(Intent.ACTION_VIEW);
                        i.setDataAndType(
                                Uri.parse("content://com.android.externalstorage.documents/document/primary%3ADownload%2Fhwshare-recv"),
                                "vnd.android.document/directory");
                        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(i);
                    } catch (Throwable t) {
                        Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse("content://downloads/public_downloads"));
                        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(i);
                    }
                    return;
                }
                Uri uri = exportToDownloads(path, name);
                if (uri == null) {
                    return;
                }
                String mime = mimeOf(name);
                if ("open".equals(action)) {
                    Intent i = new Intent(Intent.ACTION_VIEW);
                    i.setDataAndType(uri, mime);
                    i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        startActivity(i);
                    } catch (Throwable t) {
                        Intent s = new Intent(Intent.ACTION_SEND);
                        s.setType(mime);
                        s.putExtra(Intent.EXTRA_STREAM, uri);
                        s.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                        startActivity(Intent.createChooser(s, "打开方式"));
                    }
                } else if ("share".equals(action)) {
                    Intent s = new Intent(Intent.ACTION_SEND);
                    s.setType(mime);
                    s.putExtra(Intent.EXTRA_STREAM, uri);
                    s.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(Intent.createChooser(s, "分享文件"));
                }
            } catch (Throwable ignored) {
            }
        });
    }

    private String queryDisplayName(Uri u) {
        try (Cursor c = getContentResolver().query(u, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int i = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (i >= 0) {
                    return c.getString(i);
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    /** Starts text input and shows the keyboard, or stops it; called from native code. */
    public void setTextInput(boolean on) {
        runOnUiThread(() -> input.setActive(on));
    }

    /** Restarts text input when focus moves to another text input; called from native code. */
    public void restartTextInput() {
        runOnUiThread(() -> input.restart());
    }

    /** Light themes get dark system bar icons. Requires Android 11 (API 30). */
    public void setBarAppearance(boolean dark) {
        if (Build.VERSION.SDK_INT < 30) {
            return;
        }
        runOnUiThread(() -> {
            WindowInsetsController controller = getWindow().getInsetsController();
            if (controller == null) {
                return;
            }
            controller.setSystemBarsAppearance(dark ? 0 : LIGHT_BARS, LIGHT_BARS);
        });
    }

    /** Sends the insets now and whenever they change; called from native code. */
    public void watchInsets() {
        if (Build.VERSION.SDK_INT < 30) {
            return;
        }
        runOnUiThread(() -> {
            View decor = getWindow().getDecorView();
            decor.setOnApplyWindowInsetsListener((view, insets) -> {
                int types = WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout()
                        | WindowInsets.Type.ime();
                Insets edges = insets.getInsets(types);
                insetsChanged(edges.left, edges.top, edges.right, edges.bottom);
                return view.onApplyWindowInsets(insets);
            });
            decor.requestApplyInsets();
        });
    }

    /**
     * Takes a press of back only while CPUI has a popup or dialog to close; called from native
     * code.
     */
    public void setBackHandled(boolean on) {
        runOnUiThread(() -> {
            if (backHandled == on) {
                return;
            }
            backHandled = on;
            updateBackCallback();
        });
    }

    /** Rust 调用：二级页面（历史/设置）时让返回手势交给我们处理（回到主界面）。 */
    public void hwshareSetBackIntercept(boolean on) {
        runOnUiThread(() -> {
            if (appBackIntercept == on) {
                return;
            }
            appBackIntercept = on;
            updateBackCallback();
        });
    }

    private void updateBackCallback() {
        if (Build.VERSION.SDK_INT < 33) {
            return;
        }
        OnBackInvokedDispatcher dispatcher = getOnBackInvokedDispatcher();
        OnBackInvokedCallback callback = (OnBackInvokedCallback) backCallback;
        if (backHandled || appBackIntercept) {
            dispatcher.registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback);
        } else {
            dispatcher.unregisterOnBackInvokedCallback(callback);
        }
    }

    /** Before Android 13 (API 33), or where the app has not opted in to back callbacks. */
    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (backHandled || appBackIntercept) {
            backEvent();
        } else {
            super.onBackPressed();
        }
    }
}
