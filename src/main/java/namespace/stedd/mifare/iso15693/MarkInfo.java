package namespace.stedd.mifare.iso15693;

import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Информация о метке стандарта ISO 15693.
 *
 * @param retCode Код завершения запроса в этом слоте.
 * @param count   Количество байтов, полученных от метки.
 * @param flags   Флаги запроса (см. ISO 15693-3 п.7.3).
 * @param dsfid   Идентификатор формата хранения данных (data storage format identifier).
 * @param uid     Уникальный идентификатор (unique identifier).
 * @param crc16   Контрольная сумма.
 * @author Namespace Stedd
 */
public record MarkInfo(byte retCode, int count, Byte flags, Byte dsfid, byte[] uid, byte[] crc16) {

    /**
     * Создание информации о метке стандарта ISO 15693.
     *
     * @param retCode код завершения запроса в этом слоте
     * @param count   количество байтов, полученных от метки
     * @param flags   флаги запроса (см. ISO 15693-3 п.7.3)
     * @param dsfid   идентификатор формата хранения данных
     * @param uid     уникальный идентификатор
     * @param crc16   контрольная сумма
     * @author Namespace Stedd
     */
    public MarkInfo {
    }

    /**
     * Создание массива информаций о метках стандарта ISO 15693.
     *
     * @param markInfo первобайтная информация о метках
     * @return массив информаций о метках стандарта ISO 15693
     * @author Namespace Stedd
     */
    public static MarkInfo[] fromByteArray(byte[] markInfo) {
        // Список информаций о метках
        List<MarkInfo> markInfos = new ArrayList<>();
        while (markInfo.length > 0) {
            // Если длина меньше минимальной, возвращаем NULL
            if (markInfo.length < 2) {
                break;
            }
            // Определение основной информации
            byte retCode = markInfo[0];
            int count = markInfo[1];
            Byte flags = null;
            Byte dsfid = null;
            byte[] uid = new byte[8];
            byte[] crc16 = new byte[0];
            // Сразу же очищаем массив от первых двух значений
            markInfo = Arrays.copyOfRange(markInfo, 2, markInfo.length);
            // Если длина дальнейшего ответа больше 0, разбираем дальше
            if (count > 0) {
                byte[] currentInfo = Arrays.copyOfRange(markInfo, 0, count);
                markInfo = count <= markInfo.length ?
                        Arrays.copyOfRange(markInfo, count, markInfo.length) :
                        new byte[0];
                // Разбираем текущую информацию
                if (currentInfo.length >= 1) {
                    flags = currentInfo[0];
                    if (currentInfo.length >= 2) {
                        dsfid = currentInfo[1];
                        if (currentInfo.length >= 3) {
                            uid = Arrays.copyOfRange(currentInfo, 2, 10);
                            if (currentInfo.length >= 11) {
                                crc16 = Arrays.copyOfRange(currentInfo, 10, 12);
                            }
                        }
                    }
                }
            }
            // Добавление полученной структуры
            markInfos.add(new MarkInfo(retCode, count, flags, dsfid, uid, crc16));
        }
        // Возвращение массива информаций о метках
        return ExoCollection.toArray(markInfos, MarkInfo.class);
    }

    /**
     * Получение кода завершения запроса в этом слоте.
     *
     * @return код завершения запроса в этом слоте
     * @author Namespace Stedd
     */
    @Override
    public byte retCode() {
        return this.retCode;
    }

    /**
     * Получение количества байтов, полученных от метки.
     *
     * @return количество байтов, полученных от метки
     * @author Namespace Stedd
     */
    @Override
    public int count() {
        return this.count;
    }

    /**
     * Получение флагов запроса (см. ISO 15693-3 п.7.3).
     *
     * @return флаги запроса (см. ISO 15693-3 п.7.3)
     * @author Namespace Stedd
     */
    @Override
    public Byte flags() {
        return this.flags;
    }

    /**
     * Получение флагов запроса (см. ISO 15693-3 п.7.3).
     *
     * @param ifNull значение при пустом регистре
     * @return флаги запроса (см. ISO 15693-3 п.7.3)
     * @author Namespace Stedd
     */
    public byte getFlags(byte ifNull) {
        return ExoByte.parseByte(this.flags, ifNull);
    }

    /**
     * Получение идентификатора формата хранения данных.
     *
     * @return идентификатор формата хранения данных
     * @author Namespace Stedd
     */
    @Override
    public Byte dsfid() {
        return this.dsfid;
    }

    /**
     * Получение идентификатора формата хранения данных.
     *
     * @param ifNull значение при пустом регистре
     * @return идентификатор формата хранения данных
     * @author Namespace Stedd
     */
    public byte getDsfid(byte ifNull) {
        return ExoByte.parseByte(this.dsfid, ifNull);
    }

    /**
     * Получение уникального идентификатора.
     *
     * @return уникальный идентификатор (unique identifier);
     * @author Namespace Stedd
     */
    @Override
    public byte[] uid() {
        return this.uid;
    }

    /**
     * Получение контрольной суммы.
     *
     * @return контрольная сумма
     * @author Namespace Stedd
     */
    @Override
    public byte[] crc16() {
        return this.crc16;
    }

    /**
     * Преобразование информации о метке стандарта ISO 15693 в строку.
     *
     * @return строчная информация о метке стандарта ISO 15693
     * @author Namespace Stedd
     */
    @Override
    public String toString() {
        return "Метка ISO 15693: " +
                "код завершения запроса в этом слоте = {" + this.retCode + "}, " +
                "количество байтов, полученных от метки = {" + this.count + "}, " +
                "флаги запроса = {" + this.flags + "}, " +
                "идентификатор формата хранения данных = {" + this.dsfid + "}, " +
                "уникальный идентификатор = {" + ExoByte.bytesToHexString(" ", this.uid) + "}, " +
                "контрольная сумма = {" + ExoByte.bytesToHexString(" ", this.crc16) + "}.";
    }

}
