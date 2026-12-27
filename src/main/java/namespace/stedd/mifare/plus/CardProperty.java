package namespace.stedd.mifare.plus;

import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;
import org.checkerframework.checker.nullness.qual.NonNull;

import java.util.Arrays;

/**
 * Характеристика карты Mifare Plus EV1.
 *
 * @param rcOut Блок характеристик считывателя из ответа карты.
 * @param tcOut Блок характеристик карты из ответа карты.
 * @author Namespace Stedd
 */
public record CardProperty(byte[] rcOut, byte[] tcOut) {

    /**
     * Создание характеристики карты Mifare Plus EV1 по данным, пришедшим со считывателя.
     * @author Namespace Stedd
     * @param data данные, пришедшие со считывателя
     * @return характеристика карты Mifare Plus EV1
     */
    public static CardProperty of(byte[] data) {
        data = ExoCollection.leadToLength(12, data);
        return new CardProperty(
                Arrays.copyOfRange(data, 0, 6),
                Arrays.copyOfRange(data, 6, data.length)
        );
    }

    /**
     * Получение блока характеристик считывателя из ответа карты.
     *
     * @return блок характеристик считывателя из ответа карты
     * @author Namespace Stedd
     */
    @Override
    public byte[] rcOut() {
        return this.rcOut;
    }

    /**
     * Получение блока характеристик карты из ответа карты.
     *
     * @return блок характеристик карты из ответа карты
     * @author Namespace Stedd
     */
    @Override
    public byte[] tcOut() {
        return this.tcOut;
    }

    /**
     * Преобразование характеристики карты Mifare Plus EV1 в строку.
     * @author Namespace Stedd
     * @return строчная характеристика карты Mifare Plus EV1
     */
    @NonNull
    @Override
    public String toString() {
        return "Mifare Plus EV1 Property: " +
                "rc=" + ExoByte.bytesToHexString(" ", this.rcOut) +
                ", tc=" + ExoByte.bytesToHexString(" ", this.tcOut);
    }

}
