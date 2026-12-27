package namespace.stedd.mifare.classic;

import namespace.stedd.data.adapter.Notify;
import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.mifare.CmdSystem;
import namespace.stedd.mifare.MifareReader;
import namespace.stedd.mifare.type.DdMode;
import namespace.stedd.mifare.type.KeyType;
import namespace.stedd.mifare.type.UidMode;

import static namespace.stedd.mifare.MifareCmd.computeAbsoluteBlockNumber;
import static namespace.stedd.mifare.classic.MifareClassicCommand.*;
import static namespace.stedd.mifare.type.DdMode.*;

/**
 * Обмен данными с картой Mifare Classic.
 * @author Namespace Stedd
 */
public class MifareClassicControl extends CmdSystem {

    /**
     * Создание центра обмена данными с картой Mifare Classic.
     * @author Namespace Stedd
     * @param reader считыватель Mifare
     */
    public MifareClassicControl(MifareReader reader) {
        super(reader);
    }

    /**
     * Аутентификация ключом, заданным в команде.
     * @author Namespace Stedd
     * @param keyType тип ключа
     * @param snr UID карты (для карт с 7-байтовым UID[0..6],
     *            поддерживающих протокол Mifare Standard,
     *            в качестве snr[0..3] использовать байты UID[3..6])
     * @param key ключ
     * @param sectorNo номер сектора
     * @param blockNo номер блока в секторе
     * @return успех аутентификации
     */
    public boolean authKeyDirect(KeyType keyType, byte[] snr, byte[] key, int sectorNo, int blockNo) {
        return this.authKeyDirect(keyType, snr, key, computeAbsoluteBlockNumber(sectorNo, blockNo));
    }

    /**
     * Аутентификация ключом, заданным в команде.
     * @author Namespace Stedd
     * @param keyType тип ключа
     * @param snr UID карты (для карт с 7-байтовым UID[0..6],
     *            поддерживающих протокол Mifare Standard,
     *            в качестве snr[0..3] использовать байты UID[3..6])
     * @param key ключ
     * @param absBlockNo абсолютный номер блока
     * @return успех аутентификации
     */
    public boolean authKeyDirect(KeyType keyType, byte[] snr, byte[] key, int absBlockNo) {
        return this.applied(MifareStandardAuthKeyDirect, ExoCollection.mergeArrays(
                new byte[] { keyType.getCode() },
                validateSnr(snr),
                ExoCollection.leadToLength(6, key),
                new byte[] { (byte) absBlockNo }
        ));
    }

    /**
     * Аутентификация ключом, находящимся в EEPROM считывателя.
     * @author Namespace Stedd
     * @param keyType тип ключа
     * @param snr UID карты (для карт с 7-байтовым UID[0..6],
     *            поддерживающих протокол Mifare Standard,
     *            в качестве snr[0..3] использовать байты UID[3..6])
     * @param keyNum номер ключа в EEPROM считывателя
     * @param sectorNo номер сектора
     * @param blockNo номер блока в секторе
     * @return успех аутентификации
     */
    @Notify("Считыватель поддерживает в данном режиме работу с секторами с индексами 0..15, то есть с первым килобайтом памяти карты.")
    public boolean authE2(KeyType keyType, byte[] snr, byte keyNum, int sectorNo, int blockNo) {
        return this.authE2(keyType, snr, keyNum, computeAbsoluteBlockNumber(sectorNo, blockNo));
    }

    /**
     * Аутентификация ключом, находящимся в EEPROM считывателя.
     * @author Namespace Stedd
     * @param keyType тип ключа
     * @param snr UID карты (для карт с 7-байтовым UID[0..6],
     *            поддерживающих протокол Mifare Standard,
     *            в качестве snr[0..3] использовать байты UID[3..6])
     * @param keyNum номер ключа в EEPROM считывателя
     * @param absBlockNo абсолютный номер блока: 4 * Sector + Block
     * @return успех аутентификации
     */
    @Notify("Считыватель поддерживает в данном режиме работу с секторами с индексами 0..15, то есть с первым килобайтом памяти карты.")
    public boolean authE2(KeyType keyType, byte[] snr, byte keyNum, int absBlockNo) {
        return this.applied(MifareStandardAuthE2, ExoCollection.mergeArrays(
                new byte[] { keyType.getCode() },
                snr,
                new byte[] { keyNum, (byte) absBlockNo }
        ));
    }

    /**
     * Кодирование ключа (обратная совместимость).
     * @author Namespace Stedd
     * @param uncodedKey некодированный ключ
     * @return кодированный ключ
     */
    public byte[] hostCodeKey(byte[] uncodedKey) {
        return this.getData(MifareStandardHostCodeKey, uncodedKey);
    }

    /**
     * Запись ключа в EEPROM считывателя.
     * @author Namespace Stedd
     * @param keyType тип ключа
     * @param sector номер сектора
     * @param uncodedKey некодированный ключ
     * @return успех записи
     */
    @Notify("Считыватель поддерживает в данном режиме работу с секторами с индексами 0..15, то есть с первым килобайтом памяти карты.")
    public boolean writeKeyToE2(KeyType keyType, int sector, byte[] uncodedKey) {
        return this.applied(MifareStandardWriteKeyToE2, ExoCollection.mergeArrays(
                new byte[] { keyType.getCode(), (byte) sector },
                uncodedKey
        ));
    }

    /**
     * Аутентификация ключом, заданным в команде (обратная совместимость).
     * @author Namespace Stedd
     * @param keyType тип ключа
     * @param snr UID карты (для карт с 7-байтовым UID[0..6],
     *            поддерживающих протокол Mifare Standard,
     *            в качестве snr[0..3] использовать байты UID[3..6])
     * @param codedKey кодированный ключ
     * @param sectorNo номер сектора
     * @param blockNo номер блока в секторе
     * @return успех аутентификации
     */
    public boolean authKey(KeyType keyType, byte[] snr, byte[] codedKey, int sectorNo, int blockNo) {
        return this.authKey(keyType, snr, codedKey, computeAbsoluteBlockNumber(sectorNo, blockNo));
    }

    /**
     * Аутентификация ключом, заданным в команде (обратная совместимость).
     * @author Namespace Stedd
     * @param keyType тип ключа
     * @param snr UID карты (для карт с 7-байтовым UID[0..6],
     *            поддерживающих протокол Mifare Standard,
     *            в качестве snr[0..3] использовать байты UID[3..6])
     * @param codedKey кодированный ключ
     * @param absBlockNo абсолютный номер блока
     * @return успех аутентификации
     */
    public boolean authKey(KeyType keyType, byte[] snr, byte[] codedKey, int absBlockNo) {
        return this.applied(MifareStandardAuthKey, ExoCollection.mergeArrays(
                new byte[] { keyType.getCode() },
                validateSnr(snr),
                ExoCollection.leadToLength(12, codedKey),
                new byte[] { (byte) absBlockNo }
        ));
    }

    /**
     * Чтение блока.
     * @author Namespace Stedd
     * @param sectorNo номер сектора
     * @param blockNo номер блока в секторе
     * @return прочитанные из блока данные
     */
    public byte[] read(int sectorNo, int blockNo) {
        return this.read(computeAbsoluteBlockNumber(sectorNo, blockNo));
    }

    /**
     * Чтение блока.
     * @author Namespace Stedd
     * @param absBlockNo абсолютный номер блока
     * @return прочитанные из блока данные
     */
    public byte[] read(int absBlockNo) {
        return this.getData(MifareStandardRead, (byte) absBlockNo);
    }

    /**
     * Запись блока.
     * @author Namespace Stedd
     * @param sectorNo номер сектора
     * @param blockNo номер блока в секторе
     * @param data 16 байтов данных, записываемых в блок
     * @return успех записи
     */
    public boolean write(int sectorNo, int blockNo, byte[] data) {
        return this.write(computeAbsoluteBlockNumber(sectorNo, blockNo), data);
    }

    /**
     * Запись блока.
     * @author Namespace Stedd
     * @param absBlockNo абсолютный номер блока: 4 * Sector + Block
     * @param data 16 байтов данных, записываемых в блок
     * @return успех записи
     */
    public boolean write(int absBlockNo, byte[] data) {
        return this.applied(MifareStandardWrite, ExoCollection.mergeArrays(
                (byte) absBlockNo, data
        ));
    }

    /**
     * Декремент Value.
     * @author Namespace Stedd
     * @param sectorSrcNo номер исходного сектора
     * @param blockSrcNo номер исходного блока в секторе
     * @param value значение
     * @param sectorTgtNo номер сектора-результата
     * @param blockTgtNo номер блока-результата в секторе
     * @return успех декремента
     */
    public boolean decrementValue(int sectorSrcNo, int blockSrcNo, byte[] value, int sectorTgtNo, int blockTgtNo) {
        return this.operateValue(Decrement, computeAbsoluteBlockNumber(sectorSrcNo, blockSrcNo), value, computeAbsoluteBlockNumber(sectorTgtNo, blockTgtNo));
    }

    /**
     * Декремент Value.
     * @author Namespace Stedd
     * @param absSrcBlockNo абсолютный номер исходного блока
     * @param value значение
     * @param absTgtBlockNo абсолютный номер блока-результата
     * @return успех декремента
     */
    public boolean decrementValue(int absSrcBlockNo, byte[] value, int absTgtBlockNo) {
        return this.operateValue(Decrement, absSrcBlockNo, value, absTgtBlockNo);
    }

    /**
     * Инкремент Value.
     * @author Namespace Stedd
     * @param sectorSrcNo номер исходного сектора
     * @param blockSrcNo номер исходного блока в секторе
     * @param value значение
     * @param sectorTgtNo номер сектора-результата
     * @param blockTgtNo номер блока-результата в секторе
     * @return успех инкремента
     */
    public boolean incrementValue(int sectorSrcNo, int blockSrcNo, byte[] value, int sectorTgtNo, int blockTgtNo) {
        return this.operateValue(Increment, computeAbsoluteBlockNumber(sectorSrcNo, blockSrcNo), value, computeAbsoluteBlockNumber(sectorTgtNo, blockTgtNo));
    }

    /**
     * Инкремент Value.
     * @author Namespace Stedd
     * @param absSrcBlockNo абсолютный номер исходного блока
     * @param value значение
     * @param absTgtBlockNo абсолютный номер блока-результата
     * @return успех инкремента
     */
    public boolean incrementValue(int absSrcBlockNo, byte[] value, int absTgtBlockNo) {
        return this.operateValue(Increment, absSrcBlockNo, value, absTgtBlockNo);
    }

    /**
     * Восстановление Value.
     * @author Namespace Stedd
     * @param sectorSrcNo номер исходного сектора
     * @param blockSrcNo номер исходного блока в секторе
     * @param value значение
     * @param sectorTgtNo номер сектора-результата
     * @param blockTgtNo номер блока-результата в секторе
     * @return успех восстановления
     */
    public boolean restoreValue(int sectorSrcNo, int blockSrcNo, byte[] value, int sectorTgtNo, int blockTgtNo) {
        return this.operateValue(Restore, computeAbsoluteBlockNumber(sectorSrcNo, blockSrcNo), value, computeAbsoluteBlockNumber(sectorTgtNo, blockTgtNo));
    }

    /**
     * Восстановление Value.
     * @author Namespace Stedd
     * @param absSrcBlockNo абсолютный номер исходного блока
     * @param value значение
     * @param absTgtBlockNo абсолютный номер блока-результата
     * @return успех восстановления
     */
    public boolean restoreValue(int absSrcBlockNo, byte[] value, int absTgtBlockNo) {
        return this.operateValue(Restore, absSrcBlockNo, value, absTgtBlockNo);
    }

    /**
     * Операция Value.
     * @author Namespace Stedd
     * @param ddMode код операции
     * @param absSrcBlockNo абсолютный номер исходного блока
     * @param value значение
     * @param absTgtBlockNo абсолютный номер блока-результата
     * @return успех операции
     */
    public boolean operateValue(DdMode ddMode, int absSrcBlockNo, byte[] value, int absTgtBlockNo) {
        return this.applied(MifareStandardDecrementIncrementRestore, ExoCollection.mergeArrays(
                new byte[] { ddMode.getCode(), (byte) absSrcBlockNo },
                ExoCollection.leadToLength(4, value),
                new byte[] { (byte) absTgtBlockNo }
        ));
    }

    /**
     * Персонализация UID.
     * @author Namespace Stedd
     * @param uidMode режим UID (режим, в который переводится карта)
     * @return успех персонализации
     */
    public boolean ev1PersonalizeUid(UidMode uidMode) {
        return this.applied(MifareStandardEV1PersonalizeUid, uidMode.getCode());
    }

    /**
     * Изменение нагрузки антенны карт.
     * @author Namespace Stedd
     * @param isStrong необходимость установки сильного типа нагрузки
     * @return успех изменения
     */
    public boolean ev1SetLoadModulationType(boolean isStrong) {
        byte modType = (byte) (isStrong ? 0x01 : 0x00);   // Тип нагрузки
        return this.applied(MifareStandardEV1SetLoadModulationType, modType);
    }

    /**
     * Настраиваемый обмен с картой.
     * @author Namespace Stedd
     * @param timeout тайм-аут операции, единица измерения = 128 / 13.56 МГц = около 9.439528 мкс
     * @param options настройки обмена данными с картой:
     *                <ul>
     *                    <li>биты 0-3 – установить в 0;</li>
     *                    <li>бит 4 – флаг добавления контролькой суммы к запросу на карту
     *                    (высчитывается автоматически);</li>
     *                    <li>бит 5 – флаг ожидания контролькой суммы в ответе от карты
     *                    (высчитывается автоматически);</li>
     *                    <li>бит 6 – флаг использования бита четности при обмене
     *                    (высчитывается автоматически);</li>
     *                    <li>биты 7, 8-15 – установить в 0.</li>
     *                </ul>
     * @param txBuffer данные для отправки на карту
     * @return принятые от карты данные
     */
    public byte[] customExchange(short timeout, byte[] options, byte[] txBuffer) {
        // Количество значащих бит в завершающем байте запроса (0..7, 0 - все биты значащие)
        int txLastBitsCount = ExoByte.significantBitsCount(txBuffer.length > 0 ? txBuffer[txBuffer.length - 1] : 0x00);
        // Длина запроса на карту в байтах
        short txLength = (short) txBuffer.length;
        // Возвращение ответа
        return this.getDynamicDataOnly(MifareStandardCustomExchange, ExoCollection.mergeArrays(
                ExoNumber.toByteArray(timeout),
                options,
                new byte[] { (byte) txLastBitsCount },
                ExoNumber.toByteArray(txLength),
                txBuffer
        ));
    }

}
