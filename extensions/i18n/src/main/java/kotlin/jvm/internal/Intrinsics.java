package kotlin.jvm.internal;

/**
 * Minimal runtime shim for Kotlin's Intrinsics on R8-obfuscated Discord builds (357.13+)
 * where kotlin.jvm.internal.Intrinsics was renamed/stripped from the host DEX.
 */
public final class Intrinsics {
    private Intrinsics() {}

    public static void checkNotNullParameter(Object value, String paramName) {
        if (value == null) {
            throw new NullPointerException("Parameter specified as non-null is null: " + paramName);
        }
    }

    public static void checkParameterIsNotNull(Object value, String paramName) {
        if (value == null) {
            throw new IllegalArgumentException("Parameter specified as non-null is null: " + paramName);
        }
    }

    public static void checkNotNullExpressionValue(Object value, String expression) {
        if (value == null) {
            throw new NullPointerException(expression + " must not be null");
        }
    }

    public static void checkExpressionValueIsNotNull(Object value, String expression) {
        if (value == null) {
            throw new IllegalStateException(expression + " must not be null");
        }
    }

    public static void checkReturnedValueIsNotNull(Object value, String className, String methodName) {
        if (value == null) {
            throw new IllegalStateException("Method specified as non-null returned null: " + className + "." + methodName);
        }
    }

    public static void checkReturnedValueIsNotNull(Object value, String message) {
        if (value == null) {
            throw new IllegalStateException(message);
        }
    }

    public static void checkFieldIsNotNull(Object value, String className, String fieldName) {
        if (value == null) {
            throw new IllegalStateException("Field specified as non-null is null: " + className + "." + fieldName);
        }
    }

    public static void checkFieldIsNotNull(Object value, String message) {
        if (value == null) {
            throw new IllegalStateException(message);
        }
    }

    public static void checkNotNull(Object object) {
        if (object == null) {
            throw new NullPointerException();
        }
    }

    public static void checkNotNull(Object object, String message) {
        if (object == null) {
            throw new NullPointerException(message);
        }
    }

    public static boolean areEqual(Object first, Object second) {
        return first == null ? second == null : first.equals(second);
    }

    public static int compare(int thisVal, int thatVal) {
        return thisVal < thatVal ? -1 : (thisVal == thatVal ? 0 : 1);
    }

    public static int compare(long thisVal, long thatVal) {
        return thisVal < thatVal ? -1 : (thisVal == thatVal ? 0 : 1);
    }

    public static void throwNpe() {
        throw new NullPointerException();
    }

    public static void throwNpe(String message) {
        throw new NullPointerException(message);
    }

    public static void throwUninitializedPropertyAccessException(String propertyName) {
        throw new RuntimeException("lateinit property " + propertyName + " has not been initialized");
    }

    public static void throwUndefinedForReified() {
        throw new UnsupportedOperationException("This function has a reified type parameter and thus can only be inlined at compilation time, not called directly.");
    }

    public static void reifiedOperationMarker(int id, String typeParameterIdentifier) {
        throwUndefinedForReified();
    }

    public static void needClassReification() {
        throwUndefinedForReified();
    }
}
