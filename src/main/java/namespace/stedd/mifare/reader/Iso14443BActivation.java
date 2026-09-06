package namespace.stedd.mifare.reader;

import namespace.stedd.data.type.ExoByte;

import java.util.Arrays;

/**
 * Результат комплексной активации карт ISO 14443-B из состояния IDLE.
 * @author Namespace Stedd
 */
public class Iso14443BActivation {

    /**
     * Идентификатор размера буфера (для ISO14443B).
     */
    private final byte mbli;

    /**
     * ATQ карты (для ISO14443B).
     */
    private final byte[] atqb;

    /**
     * Создание результата комплексной активации карт ISO 14443-B из состояния IDLE.
     * @author Namespace Stedd
     * @param mbli идентификатор размера буфера (для ISO14443B)
     * @param atqb ATQ карты (для ISO14443B)
     */
    public Iso14443BActivation(byte mbli, byte[] atqb) {
        this.mbli = mbli;
        this.atqb = atqb;
    }

    /**
     * Создание результата комплексной активации карт ISO 14443-B из состояния IDLE.
     * @author Namespace Stedd
     * @param data пришедшие со считывателя данные
     * @return результат комплексной активации карт ISO 14443-B из состояния IDLE
     */
    public static Iso14443BActivation of(byte[] data) {
        // Идентификатор размера буфера (для ISO14443B)
        byte mbli = data.length > 0 ? data[0] : 0;
        // Размер считанного ATQ карты (для ISO14443B)
        byte atqbLength = data.length > 1 ? data[1] : 0;
        // ATQ карты (для ISO14443B)
        byte[] atqb = Arrays.copyOfRange(data, data.length > 2 ? 2 : 0, data.length);
        atqb = Arrays.copyOfRange(atqb, 0, Math.min(atqbLength, atqb.length));
        if (atqb.length < atqbLength) {
            atqb = ExoByte.mergeByteArrays(
                    new byte[atqbLength - atqb.length],
                    atqb
            );
        }
        // Формирование сущности
        return new Iso14443BActivation(mbli, atqb);
    }

    /**
     * Получение идентификатора размера буфера (для ISO14443B).
     * @author Namespace Stedd
     * @return идентификатор размера буфера (для ISO14443B)
     */
    public byte getMbli() {
        return this.mbli;
    }

    /**
     * Получение ATQ карты (для ISO14443B).
     * @author Namespace Stedd
     * @return ATQ карты (для ISO14443B)
     */
    public byte[] getAtqb() {
        return this.atqb;
    }

    /**
     * Преобразование результата комплексной активации карт ISO 14443-B из состояния IDLE в строку.
     * @author Namespace Stedd
     * @return строчный результат комплексной активации карт ISO 14443-B из состояния IDLE
     */
    @Override
    public String toString() {
        return "MBLI = " + ExoByte.bytesToHexString(this.mbli) +
                ", ATQB = " + ExoByte.bytesToHexString(this.atqb)
                ;
    }

}
