package namespace.stedd.mifare.iso18092;

/**
 * Перечисление допустимых размеров кадра.
 * @author Namespace Stedd
 */
public enum FrameSize {

    /**
     * Значение FSL для максимального размера кадра в 64 байта.
     */
    PHPAL_I18092MPI_FRAMESIZE_64((byte) 0x00),

    /**
     * Значение FSL для макс. размера кадра в 128 байт.
     */
    PHPAL_I18092MPI_FRAMESIZE_128((byte) 0x01),

    /**
     * Значение FSL для макс. размера кадра в 192 байта.
     */
    PHPAL_I18092MPI_FRAMESIZE_192((byte) 0x02),

    /**
     * Значение FSL для макс. размера кадра в 254 байта.
     */
    PHPAL_I18092MPI_FRAMESIZE_254((byte) 0x03),

    ;

    /**
     * Код размера кадра.
     */
    private final byte code;

    /**
     * Создание допустимого размера кадра.
     * @author Namespace Stedd
     * @param code код размера кадра
     */
    FrameSize(byte code) {
        this.code = code;
    }

    /**
     * Получение кода размера кадра.
     * @author Namespace Stedd
     * @return код размера кадра
     */
    public byte getCode() {
        return this.code;
    }

    /**
     * Получение размера кадра.
     * @author Namespace Stedd
     * @return размер кадра
     */
    public int getSize() {
        int size = 64 * (this.code + 1);
        return size - (size == 256 ? 2 : 0);
    }

}
