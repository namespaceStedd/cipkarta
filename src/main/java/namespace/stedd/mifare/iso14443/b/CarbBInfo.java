package namespace.stedd.mifare.iso14443.b;

import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;

import java.util.Arrays;

/**
 * Информация о карте ISO14443B.
 *
 * @param pupi     Псевдоуникальный идентификатор карты
 * @param appData  Данные для идентификации приложений, имеющихся в карте
 * @param protInfo Информация о параметрах протокола обмена с картой
 * @author Namespace Stedd
 */
public record CarbBInfo(byte[] pupi, byte[] appData, byte[] protInfo) {

    /**
     * Создание информации о карте ISO14443B.
     *
     * @param pupi     псевдоуникальный идентификатор карты
     * @param appData  данные для идентификации приложений, имеющихся в карте
     * @param protInfo информация о параметрах протокола обмена с картой
     * @author Namespace Stedd
     */
    public CarbBInfo {
    }

    /**
     * Создание информации о карте ISO14443B.
     *
     * @param cardInfo первобайтная информация о карте
     * @return информация о карте ISO14443B
     * @author Namespace Stedd
     */
    public static CarbBInfo fromByteArray(byte[] cardInfo) {
        byte[] pupi = Arrays.copyOfRange(cardInfo, 0, Math.min(4, cardInfo.length));
        byte[] appData = Arrays.copyOfRange(cardInfo, Math.min(4, cardInfo.length), Math.min(8, cardInfo.length));
        byte[] protInfo = Arrays.copyOfRange(cardInfo, Math.min(8, cardInfo.length), Math.min(11, cardInfo.length));
        pupi = ExoCollection.leadToLength(4, pupi);
        appData = ExoCollection.leadToLength(4, appData);
        protInfo = ExoCollection.leadToLength(3, protInfo);
        return new CarbBInfo(pupi, appData, protInfo);
    }

    /**
     * Получение псевдоуникального идентификатора карты.
     *
     * @return псевдоуникальный идентификатор карты;
     * @author Namespace Stedd
     */
    @Override
    public byte[] pupi() {
        return this.pupi;
    }

    /**
     * Получение данных для идентификации приложений, имеющихся в карте.
     *
     * @return данные для идентификации приложений, имеющихся в карте;
     * @author Namespace Stedd
     */
    @Override
    public byte[] appData() {
        return this.appData;
    }

    /**
     * Получение информации о параметрах протокола обмена с картой.
     *
     * @return информация о параметрах протокола обмена с картой.
     * @author Namespace Stedd
     */
    @Override
    public byte[] protInfo() {
        return this.protInfo;
    }

    /**
     * Преобразование в первобайтную информацию.
     *
     * @return исходная информация в байтах
     * @author Namespace Stedd
     */
    public byte[] toByteArray() {
        return ExoByte.mergeByteArrays(this.pupi, ExoByte.mergeByteArrays(this.appData, this.protInfo));
    }

    /**
     * Преобразование информации о карте ISO14443B в строку.
     *
     * @return строчная информация о карте ISO14443B
     * @author Namespace Stedd
     */
    @Override
    public String toString() {
        return "Карта ISO14443B: " +
                "псевдоуникальный идентификатор карты = {" + ExoByte.bytesToHexString(" ", this.pupi) + "}; " +
                "данные для идентификации приложений, имеющихся в карте = {" + ExoByte.bytesToHexString(" ", this.appData) + "}; " +
                "информация о параметрах протокола обмена с картой = {" + ExoByte.bytesToHexString(" ", this.protInfo) + "}.";
    }

}
