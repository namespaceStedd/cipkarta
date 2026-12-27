package namespace.stedd.mifare.type;

/**
 * Перечисление кодов операций.
 * @author Namespace Stedd
 */
public enum DdMode {

    /**
     * Операция декрементирования.
     */
    Decrement((byte) 0xc0),

    /**
     * Операция инкрементирования.
     */
    Increment((byte) 0xc1),

    /**
     * Операция восстановления.
     */
    Restore((byte) 0xc2),

    ;

    /**
     * Код операции.
     */
    private final byte code;

    /**
     * Создание кода операции.
     * @author Namespace Stedd
     * @param code код операции
     */
    DdMode(byte code) {
        this.code = code;
    }

    /**
     * Получение кода операции.
     * @author Namespace Stedd
     * @return код операции
     */
    public byte getCode() {
        return this.code;
    }

}
