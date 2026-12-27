package namespace.stedd.mifare.plus;

import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;
import org.checkerframework.checker.nullness.qual.NonNull;

import java.util.Arrays;

/**
 * Криптографическая подпись транзакции.
 *
 * @param tmacCounter Значение счетчика TMAC.
 * @param tmacValue значение TMAC.
 * @author Namespace Stedd
 */
public record TransactionMac(byte[] tmacCounter, byte[] tmacValue) {

    /**
     * Создание криптографической подписи транзакции по данным, пришедшим со считывателя.
     * @author Namespace Stedd
     * @param data данные, пришедшие со считывателя
     * @return криптографическая подпись транзакции
     */
    public static TransactionMac of(byte[] data) {
        data = ExoCollection.leadToLength(12, data);
        return new TransactionMac(
                Arrays.copyOfRange(data, 0, 4),
                Arrays.copyOfRange(data, 4, data.length)
        );
    }

    /**
     * Получение значения счетчика TMAC.
     *
     * @return значение счетчика TMAC
     * @author Namespace Stedd
     */
    @Override
    public byte[] tmacCounter() {
        return this.tmacCounter;
    }

    /**
     * Получение значения TMAC.
     *
     * @return значение TMAC
     * @author Namespace Stedd
     */
    @Override
    public byte[] tmacValue() {
        return this.tmacValue;
    }

    /**
     * Преобразование криптографической подписи транзакции в строку.
     * @author Namespace Stedd
     * @return строчная криптографическая подпись транзакции
     */
    @NonNull
    @Override
    public String toString() {
        return "TMAC: " +
                "counter=" + ExoByte.bytesToHexString(" ", this.tmacCounter) +
                ", value=" + ExoByte.bytesToHexString(" ", this.tmacValue);
    }

}
