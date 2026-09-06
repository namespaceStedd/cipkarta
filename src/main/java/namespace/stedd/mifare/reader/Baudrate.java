package namespace.stedd.mifare.reader;

/**
 * Перечисление возможных скоростей обмена информацией со считывателем.
 * @author Namespace Stedd
 */
public enum Baudrate {

    /**
     * Скорость 9600 бод.
     */
    BR_9600(9600),

    /**
     * Скорость 14400 бод.
     */
    BR_14400(14400),

    /**
     * Скорость 19200 бод.
     */
    BR_19200(19200),

    /**
     * Скорость 38400 бод.
     */
    BR_38400(38400),

    /**
     * Скорость 57600 бод.
     */
    BR_57600(57600),

    /**
     * Скорость 115200 бод.
     */
    BR_115200(115200),

    ;

    /**
     * Скорость передачи данных в бодах.
     */
    private final int rate;

    /**
     * Создание возможной скорости обмена информацией со считывателем.
     * @author Namespace Stedd
     * @param rate скорость передачи данных в бодах
     */
    Baudrate(int rate) {
        this.rate = rate;
    }

    /**
     * Получение скорости передачи данных в бодах.
     * @author Namespace Stedd
     * @return скорость передачи данных в бодах
     */
    public int getRate() {
        return this.rate;
    }

    /**
     * Получение целой части от операции 1500000 / rate в байтах.
     * @author Namespace Stedd
     * @return целая часть от операции
     */
    public byte getDivisor() {
        return toDivisor(this.rate);
    }

    /**
     * Получение целой части от операции 1500000 / rate в байтах.
     * @author Namespace Stedd
     * @param rate скорость передачи данных в бодах
     * @return целая часть от операции
     */
    public static byte toDivisor(int rate) {
        return (byte) (1500000 / rate);
    }

}
