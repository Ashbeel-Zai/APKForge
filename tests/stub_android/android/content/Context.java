package android.content;

import android.content.res.AssetManager;
import java.io.File;
import java.lang.ClassLoader;

/** Minimal compile stub for the apkforge loader tests. */
public class Context {
    private final String packageName;

    public Context(String packageName) {
        this.packageName = packageName;
    }

    public String getPackageName() {
        return packageName;
    }

    public Context getApplicationContext() {
        return this;
    }

    public android.content.res.AssetManager getAssets() {
        return new AssetManager();
    }

    public File getCodeCacheDir() {
        return new File("cache");
    }

    public ClassLoader getClassLoader() {
        return ClassLoader.getSystemClassLoader();
    }

    public Object startService(Intent intent) {
        return null;
    }
}
