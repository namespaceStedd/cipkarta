package namespace.stedd.mifare.desfire;

/**
 * Перечисление типов файлов у карт Mifare DES Fire.
 * @author Namespace Stedd
 */
public enum FileType {

    /**
     * Файл данных с одномоментным обновлением.
     */
    OneTimeUpdate((byte) 0x00),

    /**
     * Файл данных с резервным копированием.
     */
    Backup((byte) 0x01),

    /**
     * Файл, хранящий значение (32-битное число) с резервным копированием.
     */
    Backup32((byte) 0x02),

    /**
     * Файл, хранящий линейную последовательность записей с резервным копированием.
     */
    BackupLinearSequence((byte) 0x03),

    /**
     * Файл, хранящий циклическую последовательность записей с резервным копированием.
     */
    BackupCyclicSequence((byte) 0x04),

    ;

    /**
     * Код типа файла.
     */
    private final byte code;

    /**
     * Создание типа файла.
     * @author Namespace Stedd
     * @param code код типа файла
     */
    FileType(byte code) {
        this.code = code;
    }

    /**
     * Получение кода типа файла.
     * @author Namespace Stedd
     * @return код типа файла
     */
    public byte getCode() {
        return this.code;
    }

}
