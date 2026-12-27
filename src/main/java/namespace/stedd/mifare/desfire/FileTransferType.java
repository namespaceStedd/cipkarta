package namespace.stedd.mifare.desfire;

/**
 * Перечисление видов передачи данных у карт Mifare DES Fire.
 * @author Namespace Stedd
 */
public enum FileTransferType {

    /**
     * Открытая передача.
     */
    OpenTransfer((byte) 0x00),

    /**
     * Использование MAC-подписи.
     */
    MacSignature((byte) 0x01),

    /**
     * Передача с шифрованием.
     */
    SecureTransfer((byte) 0x03),

    ;

    /**
     * Код вида передачи данных.
     */
    private final byte code;

    /**
     * Создание вида передачи данных.
     * @author Namespace Stedd
     * @param code код вида передачи данных
     */
    FileTransferType(byte code) {
        this.code = code;
    }

    /**
     * Получение кода вида передачи данных.
     * @author Namespace Stedd
     * @return код вида передачи данных
     */
    public byte getCode() {
        return this.code;
    }

}
