package namespace.stedd.mifare.reader;

import namespace.stedd.data.type.ExoByte;

import java.util.Arrays;

/**
 * Результат комплексной активации карт ISO 14443-A из состояния IDLE.
 * @author Namespace Stedd
 */
public class Iso14443AActivation {

    /**
     * ATQ карты типа ISO14443A.
     */
    private final byte[] atq;

    /**
     * SAK карты типа ISO14443A.
     */
    private final byte sak;

    /**
     * Уникальный номер карты.
     */
    private final byte[] uid;

    /**
     * Структура Answer To Select
     * (для карт типа ISO14443A, см. ISO 14443-4 5.1, 5.2).
     */
    private final byte[] ats;

    /**
     * Создание результата комплексной активации карт ISO 14443-A из состояния IDLE.
     * @author Namespace Stedd
     * @param atq ATQ карты типа ISO14443A
     * @param sak SAK карты типа ISO14443A
     * @param uid уникальный номер карты
     * @param ats Структура Answer To Select
     *            (для карт типа ISO14443A, см. ISO 14443-4 5.1, 5.2)
     */
    public Iso14443AActivation(byte[] atq, byte sak, byte[] uid, byte[] ats) {
        this.atq = atq;
        this.sak = sak;
        this.uid = uid;
        this.ats = ats;
    }

    /**
     * Создание результата комплексной активации карт ISO 14443-A из состояния IDLE.
     * @author Namespace Stedd
     * @param data пришедшие со считывателя данные
     * @return результат комплексной активации карт ISO 14443-A из состояния IDLE
     */
    public static Iso14443AActivation of(byte[] data) {
        // ATQ карты типа ISO14443A
        byte[] atq = Arrays.copyOfRange(data, 0, Math.min(2, data.length));
        // SAK карты типа ISO14443A
        byte sak = data.length > 2 ? data[2] : 0;
        // Длина уникального номера карты TODO x2: (может быть 4, 7 или 10)
        int uidLength = data.length > 3 ? data[3] : 0;
        // Уникальный номер карты
        int startUidIndex = Math.min(uidLength, data.length) + 1;
        byte[] uid = Arrays.copyOfRange(data, startUidIndex, startUidIndex + uidLength);
        // Первый байт структуры Answer To Select, который содержит её длину
        int atsFirstByte = 4 + uidLength;
        int atsLength = data.length > atsFirstByte ? data[atsFirstByte] : 0;
        // Структура Answer To Select (для карт типа ISO14443A, см. ISO 14443-4 5.1, 5.2)
        byte[] ats = Arrays.copyOfRange(data, data.length > atsFirstByte + 1 ? atsFirstByte + 1 : 0, data.length);
        ats = Arrays.copyOfRange(ats, 0, Math.min(atsLength, ats.length));
        if (ats.length < atsLength) {
            ats = ExoByte.mergeByteArrays(
                    new byte[atsLength - ats.length],
                    ats
            );
        }
        // Формирование сущности
        return new Iso14443AActivation(atq, sak, uid, ats);
    }

    /**
     * Получение ATQ карты типа ISO14443A.
     * @author Namespace Stedd
     * @return ATQ карты типа ISO14443A
     */
    public byte[] getAtq() {
        return this.atq;
    }

    /**
     * Получение SAK карты типа ISO14443A.
     * @author Namespace Stedd
     * @return SAK карты типа ISO14443A
     */
    public byte getSak() {
        return this.sak;
    }

    /**
     * Получение уникального номера карты.
     * @author Namespace Stedd
     * @return уникальный номер карты
     */
    public byte[] getUid() {
        return this.uid;
    }

    /**
     * Получение структуры Answer To Select.
     * @author Namespace Stedd
     * @return структура Answer To Select
     */
    public byte[] getAts() {
        return this.ats;
    }

    /**
     * Преобразование результата комплексной активации карт ISO 14443-A из состояния IDLE в строку.
     * @author Namespace Stedd
     * @return строчный результат комплексной активации карт ISO 14443-A из состояния IDLE
     */
    @Override
    public String toString() {
        return "ATQ = " + ExoByte.bytesToHexString(this.atq) +
                ", SAK = " + ExoByte.bytesToHexString(this.sak) +
                ", UID = " + ExoByte.bytesToHexString(this.uid) +
                ", ATS = " + ExoByte.bytesToHexString(this.ats)
                ;
    }

}
