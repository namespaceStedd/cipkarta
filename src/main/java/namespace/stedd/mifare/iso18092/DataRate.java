package namespace.stedd.mifare.iso18092;

/**
 * Перечисление скоростей передачи данных (битрейт)
 * при настройке взаимодействия между NFC-ридером и NFC-картой.
 * @author Namespace Stedd
 */
public enum DataRate {

    /**
     * Скорость 106 кбит/с.
     */
    PHPAL_I18092MPI_DATARATE_106((byte) 0x00),

    /**
     * Скорость 212 кбит/с.
     */
    PHPAL_I18092MPI_DATARATE_212((byte) 0x01),

    /**
     * Скорость 424 кбит/с.
     */
    PHPAL_I18092MPI_DATARATE_424((byte) 0x02),

    ;

    /**
     * Код скорости передачи данных.
     */
    private final byte code;

    /**
     * Создание скоростей передачи данных.
     * @author Namespace Stedd
     * @param code код скорости передачи данных
     */
    DataRate(byte code) {
        this.code = code;
    }

    /**
     * Получение кода скорости передачи данных.
     * @author Namespace Stedd
     * @return кода скорость передачи данных
     */
    public byte getCode() {
        return this.code;
    }

    /**
     * Получение скорости передачи данных.
     * @author Namespace Stedd
     * @return скорость передачи данных
     */
    public int getRate() {
        return 106 * (int) Math.pow(2, this.code);
    }

}
